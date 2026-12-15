package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/spf13/cobra"
)

// Generated application keys contain a ULID and 32 random bytes in raw
// base64url. The public prefix alone appears in safe administrative output.
var appKeyPattern = regexp.MustCompile(`ply_sk_[0-9A-HJKMNP-TV-Z]{26}[.][A-Za-z0-9_-]{43}`)

var errAppKeyFound = errors.New("application key detected")

type appKeyReport struct {
	Scope     string            `json:"scope"`
	Tracked   int               `json:"tracked_files"`
	Artifacts int               `json:"client_files"`
	Checks    map[string]string `json:"checks"`
}

func verifyAppKeysCommand() *cobra.Command {
	var repo, dist string
	var submodules []string
	var asJSON bool
	cmd := &cobra.Command{
		Use:           "app-keys",
		Short:         "check tracked files, the Git index and a browser build for plaintext EvenRel application keys",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			report, failure := verifyAppKeys(cmd.Context(), repo, dist, submodules)
			if failure != nil {
				if asJSON {
					if err := json.NewEncoder(cmd.OutOrStdout()).Encode(failure); err != nil {
						return err
					}
				}
				return failure
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "No plaintext EvenRel application keys detected in the index, %d tracked files and %d client files.\n", report.Tracked, report.Artifacts)
			return err
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&repo, "repository", "", "trusted Git working tree root")
	flags.StringVar(&dist, "client-dist", "", "browser build directory relative to the repository")
	flags.StringArrayVar(&submodules, "submodule", nil, "expected first-level submodule path to verify at its pinned commit (repeatable)")
	flags.BoolVar(&asJSON, "json", false, "write the verification report as JSON")
	return cmd
}

func verifyAppKeys(ctx context.Context, repo, dist string, submodules []string) (*appKeyReport, *apierr.Error) {
	fail := func(check string, cause error) (*appKeyReport, *apierr.Error) {
		advice := "Specify a trusted Git working tree root and a relative browser build directory inside it."
		switch check {
		case "git_index":
			advice = "Use Git 2.45 or newer and a populated index without symlinks, missing objects or unresolved merges. List each initialized first-level submodule with --submodule and check its pinned commit and index."
		case "tracked_files":
			advice = "Check that every tracked file is present, readable and a regular file in this working tree."
		case "client_dist":
			advice = "Build the browser client first and select its nonempty output directory. Remove links and nested Git metadata from the build."
		}
		if errors.Is(cause, errAppKeyFound) {
			advice = "Remove the application key from source and client builds. Rotate any exposed key, rebuild and check again."
		}
		return nil, verificationFailure("app_keys", "Application key", "VALIDATION_FAILED", check, advice)
	}
	dist = filepath.Clean(dist)
	if repo == "" || dist == "." || !filepath.IsLocal(dist) {
		return fail("input", nil)
	}
	root, err := os.OpenRoot(repo)
	if err != nil {
		return fail("repository", err)
	}
	defer func() { _ = root.Close() }()
	if info, err := root.Lstat(".git"); err != nil || !info.IsDir() && !info.Mode().IsRegular() {
		return fail("repository", err)
	}
	var dir string
	for _, part := range strings.Split(filepath.ToSlash(dist), "/") {
		if strings.EqualFold(part, ".git") {
			return fail("input", nil)
		}
		dir = filepath.Join(dir, part)
		if info, err := root.Lstat(dir); err != nil || !info.IsDir() {
			return fail("client_dist", err)
		}
	}
	build, err := root.OpenRoot(dist)
	if err != nil {
		return fail("client_dist", err)
	}
	defer func() { _ = build.Close() }()
	// Read the index separately. An unstaged correction can hide a staged
	// credential from a scan of the working tree alone.
	expected := make(map[string]bool, len(submodules))
	for _, path := range submodules {
		if !fs.ValidPath(path) || path == "." || expected[path] {
			return fail("input", nil)
		}
		expected[path] = true
	}
	buf := make([]byte, 64<<10)
	count, check, err := scanAppKeyTree(ctx, repo, root, expected, buf)
	if err != nil {
		return fail(check, err)
	}
	report := &appKeyReport{Scope: "app_keys", Tracked: count}
	err = fs.WalkDir(build.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.EqualFold(d.Name(), ".git") {
			return fs.ErrInvalid
		}
		if d.IsDir() {
			return nil
		}
		if err := checkAppKeyFile(ctx, build, path, buf); err != nil {
			return err
		}
		report.Artifacts++
		return nil
	})
	if err != nil || report.Artifacts == 0 {
		return fail("client_dist", err)
	}
	report.Checks = map[string]string{"git_index": "passed", "tracked_files": "passed", "client_dist": "passed"}
	return report, nil
}

func scanAppKeyTree(ctx context.Context, repo string, root *os.Root, expected map[string]bool, buf []byte) (int, string, error) {
	entries, err := appKeyIndex(ctx, repo)
	if err != nil {
		return 0, "git_index", err
	}
	count := 0
	for record := range bytes.SplitSeq(entries, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		header, path, ok := bytes.Cut(record, []byte{'\t'})
		if !ok || !bytes.HasSuffix(header, []byte(" 0")) {
			return 0, "git_index", fs.ErrInvalid
		}
		if bytes.HasPrefix(header, []byte("160000 ")) && expected[string(path)] {
			delete(expected, string(path))
			commit := string(header[len("160000 ") : len(header)-2])
			n, check, err := scanAppKeySubmodule(ctx, repo, root, string(path), commit, buf)
			if err != nil {
				return 0, check, err
			}
			count += n
			continue
		}
		if !bytes.HasPrefix(header, []byte("100")) {
			return 0, "git_index", fs.ErrInvalid
		}
		if err := checkAppKeyFile(ctx, root, string(path), buf); err != nil {
			return 0, "tracked_files", err
		}
		count++
	}
	if count == 0 || len(expected) != 0 {
		return 0, "git_index", fs.ErrInvalid
	}
	return count, "", nil
}

// Never fetch or initialize a checkout during verification. A staged replacement
// of a submodule file must not conceal content in the parent's pinned tree.
func scanAppKeySubmodule(ctx context.Context, repo string, root *os.Root, path, commit string, buf []byte) (int, string, error) {
	name, err := filepath.Localize(path)
	if err != nil {
		return 0, "git_index", err
	}
	var dir string
	for _, part := range strings.Split(path, "/") {
		dir = filepath.Join(dir, part)
		if info, err := root.Lstat(dir); err != nil || !info.IsDir() {
			return 0, "git_index", fs.ErrInvalid
		}
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		return 0, "git_index", err
	}
	defer func() { _ = child.Close() }()
	if info, err := child.Lstat(".git"); err != nil || !info.IsDir() && !info.Mode().IsRegular() {
		return 0, "git_index", fs.ErrInvalid
	}
	repo = filepath.Join(repo, name)
	head, err := appKeyGit(ctx, repo, "rev-parse", "--verify", "HEAD^{commit}").Output()
	if err != nil || strings.TrimSpace(string(head)) != commit {
		return 0, "git_index", fs.ErrInvalid
	}
	count, check, err := scanAppKeyTree(ctx, repo, child, nil, buf)
	if err != nil {
		return 0, check, err
	}
	if err := appKeyGit(ctx, repo, "diff-index", "--cached", "--quiet", "--no-ext-diff", "--no-textconv", commit, "--").Run(); err != nil {
		return 0, "git_index", err
	}
	return count, "", nil
}

// Ignore ambient repository and index overrides and prevent lazy fetching.
func appKeyGit(ctx context.Context, repo string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--no-lazy-fetch", "--no-replace-objects", "-c", "core.fsmonitor=false"}, args...)...)
	cmd.Dir = repo
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(strings.ToUpper(name), "GIT_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C")
	return cmd
}

func appKeyIndex(ctx context.Context, repo string) ([]byte, error) {
	grep := appKeyGit(ctx, repo, "grep", "--cached", "--quiet", "--no-textconv", "--no-recurse-submodules", "-a", "-E", "-e", appKeyPattern.String(), "--")
	var diagnostics bytes.Buffer
	grep.Stderr = &diagnostics
	err := grep.Run()
	if err == nil {
		return nil, errAppKeyFound
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || diagnostics.Len() != 0 {
		return nil, err
	}
	list := appKeyGit(ctx, repo, "ls-files", "--cached", "--stage", "-z")
	list.Stderr = &diagnostics
	stdout, err := list.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := list.Start(); err != nil {
		return nil, err
	}
	const limit = 32 << 20
	entries, readErr := io.ReadAll(io.LimitReader(stdout, limit+1))
	_ = stdout.Close()
	if err := list.Wait(); err != nil || readErr != nil || len(entries) > limit || diagnostics.Len() != 0 {
		return nil, fs.ErrInvalid
	}
	return entries, nil
}

func checkAppKeyFile(ctx context.Context, root *os.Root, path string, buf []byte) error {
	name, err := filepath.Localize(path)
	if err != nil {
		return err
	}
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return fs.ErrInvalid
	}
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return fs.ErrInvalid
	}
	// Keep a full key minus one byte across reads, including minified files
	// with no line breaks and binary assets containing embedded text.
	const overlap = len("ply_sk_") + 26 + len(".") + 43 - 1
	var total int64
	offset := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := file.Read(buf[offset:])
		total += int64(n)
		data := buf[:offset+n]
		if appKeyPattern.Match(data) {
			return errAppKeyFound
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		offset = copy(buf, data[max(0, len(data)-overlap):])
	}
	if total != info.Size() {
		return fs.ErrInvalid
	}
	return nil
}
