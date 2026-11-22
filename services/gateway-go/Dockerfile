# syntax=docker/dockerfile:1.7
# Build from the repository root (the service imports libs/go):
#   docker build -f services/gateway-go/Dockerfile .
FROM golang:1.27-bookworm AS build
ENV GOWORK=off
WORKDIR /src
COPY libs/go/go.mod libs/go/go.sum libs/go/
COPY services/gateway-go/go.mod services/gateway-go/go.sum services/gateway-go/
RUN --mount=type=cache,target=/go/pkg/mod cd services/gateway-go && go mod download
COPY libs/go libs/go
COPY services/gateway-go services/gateway-go
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build     cd services/gateway-go && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/gateway ./cmd/gateway

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gateway /gateway
USER 65532:65532
EXPOSE 8080 8443
ENTRYPOINT ["/gateway"]
CMD ["serve"]
