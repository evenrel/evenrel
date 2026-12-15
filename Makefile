GO ?= go
SCIM_RACE_TEST = ^TestSCIMDirectoryDeltaThroughPublicProcess$$

.PHONY: gen check web-check web-build go-sdk-check js-sdk-check python-sdk-check dev test build migrate openapi
.PHONY: check-race check-race-workspace check-race-scim sdk-contract-check

gen:
	$(GO) tool sqlc generate
	$(GO) tool sqlc generate -f examples/invoice-saas/sqlc.yaml
	$(GO) run ./internal/tools/schema-snapshot
	$(GO) run ./internal/tools/openapi
	cd web && bun install --frozen-lockfile && bun run gen

# Each test package starts its own PostgreSQL container; cap concurrent startups.
check: export GOFLAGS += -p=4
check: gen
	git diff --exit-code
	$(MAKE) sdk-contract-check
	$(MAKE) web-check
	$(GO) run ./cmd/evenrel verify app-keys --json --repository . --client-dist web/dist/hosted --submodule sdk/go --submodule sdk/js --submodule sdk/python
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

# Each SDK owns its generator. Check its pinned input against this server.
sdk-contract-check:
	git diff --no-index --exit-code --ignore-cr-at-eol openapi/server.json sdk/go/openapi/server.json
	git diff --no-index --exit-code --ignore-cr-at-eol openapi/server.json sdk/js/openapi/server.json
	git diff --no-index --exit-code --ignore-cr-at-eol openapi/server.json sdk/python/openapi/server.json

go-sdk-check:
	$(GO) -C sdk/go mod verify
	$(GO) -C sdk/go test -race ./...
	$(GO) -C sdk/go vet ./...
	$(GO) tool govulncheck -C sdk/go ./...

js-sdk-check:
	cd sdk/js && bun install --frozen-lockfile --ignore-scripts && bun run build && bun run test
	node --test sdk/js/test/client.test.mjs
	$(GO) test -race -tags jssdk ./internal/plane/server ./internal/plane/principal -run "^TestJavaScriptSDK" -count=1

python-sdk-check:
	$(MAKE) -C sdk/python check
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
