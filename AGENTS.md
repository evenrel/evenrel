# EvenRel implementation rules

This repository contains the EvenRel Go service, CLI and same-origin hosted sign-in.
Start with the [setup guide](README.md#run-locally). Check [go.mod](go.mod)
for the toolchain and dependencies and the [Makefile](Makefile) for the
generation and verification commands.

Use the [principal API](openapi/principal.json) for user sessions and Space
governance and the [operations API](openapi/ops.json) for deployment administration.
The [console integration guide](skills/evenrel-admin/SKILL.md) explains how to
keep those authorities separate. Application backends use the
[server API](openapi/server.json) and the [application guide](skills/evenrel-app/SKILL.md).

- Go 1.26+, PostgreSQL 17+, pgx v5, Huma v2, sqlc, goose v3, River, jwx v3, and `caarlos0/env/v11` are the fixed stack.
- SQL migrations are the schema source of truth. Queries live in `internal/<domain>/queries/*.sql` and generated sqlc output is never edited.
- Register JSON routes only through `internal/route.Register` with a complete `route.NewSpec` declaration. Non-JSON protocol handlers must be registered in the same route declaration registry.
- `internal/authz/engine` and `internal/authz/delta` are pure functions. They cannot import database, HTTP, OS, or call `time.Now`.
- `store.InTx` is the only transaction entry point.
- Secrets use `internal/secret.Secret` and must never be logged or returned after creation.
- Run `make gen` after changing migrations, queries, or API types. Run `make check` before claiming completion.
- Before SDK checks, run `git submodule update --init -- sdk/go sdk/js sdk/python`. Each SDK owns its generated types and tests. Update its pinned revision after reviewing API changes and run `make sdk-contract-check` against the generated Server API.
- Do not add an ORM, Redis, message broker, or a second persistence system.

## Change and verification map

Keep instructions, examples and CLI help usable from a standalone checkout.
Link to files in this repository or to public sources. Use the following checks
when changing the service.

| Change | Source of truth | Verify afterward |
| --- | --- | --- |
| Schema or migration | `migrations/` | `make gen` |
| SQL query | `internal/<domain>/queries/` | `make gen` |
| JSON route or API type | Go input/output types and `route.Register` | `make gen` |
| Authorization policy | `internal/authz/engine` and `internal/authorization` | focused tests, then `make check` |
| Hosted authentication frontend | `web/hosted/` and the generated principal contract | `make web-check` |
| Any backend change | the owning package and its tests | `make check` |

Do not edit generated sqlc, schema, or OpenAPI files by hand. A completed change must leave generated output clean and must include an automated test for changed behavior.
