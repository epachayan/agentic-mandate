# syntax=docker/dockerfile:1.7
# Build from the repository root (the service imports libs/go):
#   docker build -f services/trust-go/Dockerfile .
FROM golang:1.27-bookworm AS build
ENV GOWORK=off
WORKDIR /src
COPY libs/go/go.mod libs/go/go.sum libs/go/
COPY services/trust-go/go.mod services/trust-go/go.sum services/trust-go/
RUN --mount=type=cache,target=/go/pkg/mod cd services/trust-go && go mod download
COPY libs/go libs/go
COPY services/trust-go services/trust-go
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build     cd services/trust-go && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/trust ./cmd/trust

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/trust /trust
USER 65532:65532
EXPOSE 8080 8443
ENTRYPOINT ["/trust"]
CMD ["serve"]
