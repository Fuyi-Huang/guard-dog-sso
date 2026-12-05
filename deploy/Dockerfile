FROM golang:alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/guard-dog-sso ./cmd/server

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /out/guard-dog-sso /app/guard-dog-sso
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/guard-dog-sso"]
