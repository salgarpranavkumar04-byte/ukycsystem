# Build stage
FROM golang:1.26-alpine AS builder

WORKDIR /build

# Copy go.work and module files for caching
COPY go.work ./
COPY services/api-gateway/go.mod services/api-gateway/go.sum ./services/api-gateway/

# Download dependencies
RUN cd services/api-gateway && go mod download

# Copy source code
COPY services/api-gateway/ ./services/api-gateway/
COPY packages/ ./packages/

# Build the binary
RUN cd services/api-gateway && CGO_ENABLED=0 GOOS=linux go build -o /api-gateway ./cmd/api-gateway

# Runtime stage
FROM alpine:3.21

RUN apk --no-cache add ca-certificates

COPY --from=builder /api-gateway /usr/local/bin/api-gateway

EXPOSE 8080

ENTRYPOINT ["api-gateway"]
