FROM rust:1-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock scanner.regex ./
COPY src ./src
RUN cargo build --release --locked

FROM scratch
COPY --from=builder /src/target/release/vestibule /vestibule
EXPOSE 8080
ENTRYPOINT ["/vestibule"]
