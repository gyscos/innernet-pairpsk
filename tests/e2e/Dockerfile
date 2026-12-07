FROM rust:slim-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends wireguard-tools iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/innernet-pairpsk /usr/local/bin/
