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
RUN CGO_ENABLED=0 go build -trimpath -o /out/evenrel ./cmd/evenrel

FROM alpine:3.22

RUN addgroup -S evenrel && adduser -S -G evenrel evenrel
COPY --from=build /out/evenrel /usr/local/bin/evenrel
USER evenrel
ENTRYPOINT ["/usr/local/bin/evenrel"]
