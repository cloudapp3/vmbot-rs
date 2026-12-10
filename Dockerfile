FROM rust:1.85-alpine AS builder
RUN apk add --no-cache musl-dev git
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /src/target/release/vmbot-rs /vmbot-rs
ENTRYPOINT ["/vmbot-rs"]
