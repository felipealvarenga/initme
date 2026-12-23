# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates/initme-core/Cargo.toml crates/initme-core/Cargo.toml
COPY crates/initme-cli/Cargo.toml crates/initme-cli/Cargo.toml
RUN mkdir -p crates/initme-core/src crates/initme-cli/src \
    && printf '' > crates/initme-core/src/lib.rs \
    && printf 'fn main() {}\n' > crates/initme-cli/src/main.rs \
    && printf '' > crates/initme-cli/src/lib.rs \
    && cargo build --release --locked -p initme-cli \
    && rm -rf crates/initme-core/src crates/initme-cli/src

COPY crates ./crates
RUN touch crates/initme-core/src/lib.rs crates/initme-cli/src/lib.rs crates/initme-cli/src/main.rs \
    && cargo build --release --locked -p initme-cli

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 initme \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin initme \
    && mkdir -p /vault /state \
    && chown -R initme:initme /vault /state

COPY --from=builder /src/target/release/initme /usr/local/bin/initme

USER initme

ENV INITME_VAULT=/vault \
    INITME_STATE=/state \
    INITME_BIND=0.0.0.0:8080

EXPOSE 8080

ENTRYPOINT ["initme"]
CMD ["serve"]
