GO ?= go
SCIM_RACE_TEST = ^TestSCIMDirectoryDeltaThroughPublicProcess$$

.PHONY: gen check web-check web-build go-sdk-check js-sdk-check python-sdk-check dev test build migrate openapi
.PHONY: check-race check-race-workspace check-race-scim

gen:
	$(GO) tool sqlc generate
	$(GO) tool sqlc generate -f examples/invoice-saas/sqlc.yaml
	$(GO) run ./internal/tools/schema-snapshot
	$(GO) run ./internal/tools/openapi
	cd web && bun install --frozen-lockfile && bun run gen
	cd sdk && bun install --frozen-lockfile && bun run gen
	cd sdk/python && uv run --locked datamodel-codegen --input ../../openapi/server.json --input-file-type openapi --output src/evenrel/_generated.py --output-model-type pydantic_v2.BaseModel --target-python-version 3.11 --disable-timestamp --strict-refs --extra-fields forbid --use-standard-collections --use-union-operator --formatters builtin --use-annotated

# Each test package starts its own PostgreSQL container; cap concurrent startups.
check: export GOFLAGS += -p=4
check: gen
	git diff --exit-code
	$(MAKE) web-check
	$(GO) run ./cmd/evenrel verify app-keys --json --repository . --client-dist web/dist/hosted
	$(MAKE) go-sdk-check
	$(MAKE) js-sdk-check
	$(MAKE) python-sdk-check
	$(GO) tool golangci-lint run
	$(MAKE) -j2 check-race
	$(GO) vet ./...
	$(GO) tool govulncheck ./...
	git diff --check

# The public SCIM journey waits for real TOTP steps. Start it alongside the
# remaining packages so its time budget does not depend on CLI test order.
check-race: check-race-workspace check-race-scim

check-race-workspace:
	$(GO) test -race ./... -p=3 -timeout=25m -skip "$(SCIM_RACE_TEST)"

check-race-scim:
	$(GO) test -race ./cmd/evenrel -p=1 -timeout=25m -run "$(SCIM_RACE_TEST)"

web-check:
	cd web && bun install --frozen-lockfile && bun run typecheck && bun run test --run && bun run build

web-build:
	cd web && bun install --frozen-lockfile && bun run build

# The root module's ./... pattern stops at the SDK module boundary.
go-sdk-check:
	$(GO) -C sdk/go mod verify
	$(GO) -C sdk/go test -race ./...
	$(GO) -C sdk/go vet ./...
	$(GO) tool govulncheck -C sdk/go ./...

js-sdk-check:
	cd sdk && bun install --frozen-lockfile && bun run build && bun run test
	node --test sdk/js/test/client.test.mjs
	$(GO) test -race -tags jssdk ./internal/plane/server ./internal/plane/principal -run "^TestJavaScriptSDK" -count=1

python-sdk-check:
	cd sdk/python && uv run --locked pyright && uv run --locked pytest -q
	$(GO) test -race -tags pysdk ./internal/plane/server -run "^TestPythonSDK" -count=1

dev:
	docker compose -f docker-compose.dev.yml up --build

test:
	$(GO) test ./...
	$(GO) -C sdk/go test ./...

build: web-build
	$(GO) build ./cmd/evenrel

migrate:
	$(GO) run ./cmd/evenrel migrate

openapi:
	$(GO) run ./internal/tools/openapi
