# Use a native Linux musl builder per architecture.
FROM rust:1.96-alpine AS build
RUN apk add --no-cache build-base protobuf pkgconf
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ ./crates/
RUN cargo build --release --locked -p veil-relay

FROM alpine:3.23
RUN apk add --no-cache ca-certificates && \
    addgroup -S -g 11001 relay && adduser -S -D -H -u 11001 -G relay relay && \
    mkdir -p /var/lib/veil-relay /etc/veil-relay && \
    chown relay:relay /var/lib/veil-relay && chmod 0700 /var/lib/veil-relay
COPY --from=build /src/target/release/veil-relay /usr/local/bin/
USER 11001:11001
EXPOSE 443/tcp 7842/udp 80/tcp
ENTRYPOINT ["veil-relay","--config","/etc/veil-relay/relay.toml"]
CMD ["serve"]
