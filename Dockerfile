# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.26.1-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/neutron-bridge ./cmd/neutron-bridge && \
    mkdir -p /data && chmod 0700 /data

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/neutron-bridge /usr/local/bin/neutron-bridge
COPY --from=builder --chown=65532:65532 /data /data

ENV NEUTRON_CONFIG_DIR=/data \
    NEUTRON_BIND=0.0.0.0 \
    NEUTRON_TLS=true

VOLUME ["/data"]
EXPOSE 1993 1465

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/neutron-bridge", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/neutron-bridge"]
CMD ["serve"]
