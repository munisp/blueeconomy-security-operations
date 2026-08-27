# syntax=docker/dockerfile:1
# Multi-stage build for the BlueEconomy detection engine and OpenCTI bridge.
# The runtime image is distroless and runs as a non-root user; it carries no
# shell, package manager, credentials or configuration defaults.

FROM golang:1.25 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/detection-engine ./cmd/detection-engine \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/opencti-bridge ./cmd/opencti-bridge \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/integration-verifier ./cmd/integration-verifier

FROM gcr.io/distroless/static-debian12:nonroot AS runtime
COPY --from=build /out/detection-engine /usr/local/bin/detection-engine
COPY --from=build /out/opencti-bridge /usr/local/bin/opencti-bridge
COPY --from=build /out/integration-verifier /usr/local/bin/integration-verifier
# The approved detection rule document is mounted at runtime (read-only); it
# is environment-owned and never baked into the image.
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/detection-engine"]
