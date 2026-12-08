# Stage 1: Build
FROM golang:1.25-alpine AS builder

WORKDIR /build

# Download dependencies first (layer cache)
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w" \
    -o /llm-hasher \
    ./cmd/llm-hasher
RUN mkdir /vault && touch /vault/.keep

# Stage 2: Runtime (minimal)
FROM gcr.io/distroless/static:nonroot

WORKDIR /app
COPY --from=builder /llm-hasher /app/llm-hasher
COPY --from=builder --chown=65532:65532 /vault /app/data
COPY configs/config.example.yaml /app/configs/config.yaml

EXPOSE 8080
ENTRYPOINT ["/app/llm-hasher"]
