FROM --platform=$BUILDPLATFORM golang:1.27-bookworm AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/fileline ./cmd/server && \
    mkdir -p /out/app/data /out/app/uploads /out/app/chunks && \
    chmod 0750 /out/app/data /out/app/uploads /out/app/chunks

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata su-exec \
    && addgroup -S -g 65532 fileline \
    && adduser -S -u 65532 -G fileline -h /app fileline

WORKDIR /app

COPY --from=builder --chown=65532:65532 /out/app /app
COPY --from=builder /out/fileline /usr/local/bin/fileline
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh

# Starts as root only to fix ownership of bind-mounted volumes, then drops to
# PUID:PGID (default 65532) before running the app.
ENV PUID=65532 PGID=65532

EXPOSE 8080 443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/fileline", "-healthcheck"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["fileline"]
