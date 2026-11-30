# syntax=docker/dockerfile:1

# Build stage runs on the host platform and cross-compiles for the target.
FROM --platform=$BUILDPLATFORM golang:1.27-trixie@sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee AS build

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG REVISION=unknown

WORKDIR /src

ENV GOWORK=off \
    CGO_ENABLED=0

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
      -ldflags "-s -w \
        -X github.com/KazuhaHub/entra-forward-auth/internal/version.Version=${VERSION} \
        -X github.com/KazuhaHub/entra-forward-auth/internal/version.Revision=${REVISION}" \
      -o /out/entra-forward-auth ./cmd/entra-forward-auth

# Final image: static binary on distroless, no shell, runs as non-root.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931

ARG VERSION=dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="entra-forward-auth" \
      org.opencontainers.image.description="Forward-auth service that validates HTTP Basic credentials against Microsoft Entra ID for nginx, Traefik and Caddy" \
      org.opencontainers.image.source="https://github.com/KazuhaHub/entra-forward-auth" \
      org.opencontainers.image.url="https://github.com/KazuhaHub/entra-forward-auth" \
      org.opencontainers.image.documentation="https://github.com/KazuhaHub/entra-forward-auth#readme" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="KazuhaHub" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

COPY --from=build /out/entra-forward-auth /usr/local/bin/entra-forward-auth

ENV LISTEN=0.0.0.0:5002
EXPOSE 5002
USER nonroot:nonroot

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/entra-forward-auth", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/entra-forward-auth"]
