FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web
RUN cargo build --release --locked
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* && groupadd -g 10001 originpilot && useradd -u 10001 -g 10001 -M -d /data originpilot && mkdir -p /data && chown 10001:10001 /data
COPY --from=build /src/target/release/originpilot /usr/local/bin/originpilot
USER 10001:10001
ENV ORIGINPILOT_DATA=/data ORIGINPILOT_LISTEN=0.0.0.0:8080
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/originpilot"]
