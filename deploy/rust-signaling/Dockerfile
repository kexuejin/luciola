# Multi-stage build for the self-hostable Luciola WAN signaling/relay server.
# Build from the repository root:
#   docker build -f deploy/rust-signaling/Dockerfile -t luciola-signaling .
# Run:
#   docker run --rm -p 8787:8787 luciola-signaling

FROM rust:1.88-slim AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY bindings ./bindings
RUN cargo build --release --bin luciola-signaling

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/luciola-signaling /usr/local/bin/luciola-signaling
EXPOSE 8787
ENV LUCIOLA_SIGNALING_BIND=0.0.0.0:8787
ENTRYPOINT ["/usr/local/bin/luciola-signaling"]
