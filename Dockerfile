FROM oven/bun:1.3.14 AS web

WORKDIR /src
COPY openapi/principal.json ./openapi/
COPY web/ ./web/
WORKDIR /src/web
RUN bun install --frozen-lockfile && bun run build

FROM golang:1.26-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist/hosted ./web/dist/hosted
RUN CGO_ENABLED=0 go build -trimpath -o /out/plystra-auth ./cmd/plystra-auth

FROM alpine:3.22

RUN addgroup -S auth && adduser -S -G auth auth
COPY --from=build /out/plystra-auth /usr/local/bin/plystra-auth
USER auth
ENTRYPOINT ["/usr/local/bin/plystra-auth"]
