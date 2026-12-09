FROM rust:1.88-alpine AS builder
RUN apk add --no-cache build-base git ca-certificates
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src/ ./src/
RUN cargo build --release --locked

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /src/target/release/vmbot-rs /vmbot-rs
ENTRYPOINT ["/vmbot-rs"]
