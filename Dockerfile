# vault-broker server image: broker + vault-exec + the Bitwarden CLI (for bw:// secrets).
FROM rust:1.100.1-slim-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p vault-broker -p vault-exec

FROM node:22-bookworm-slim
RUN npm install -g @bitwarden/cli@2026.11.2 \
 && npm cache clean --force \
 && apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/vault-broker /src/target/release/vault-exec /usr/local/bin/
ENV VAULT_BROKER_STATE_DIR=/var/lib/vault-broker \
    VAULT_BROKER_POLICY=/etc/vault-broker/policy.yaml \
    VAULT_BROKER_LISTEN=unix:/run/vault-broker/vault-broker.sock
VOLUME ["/var/lib/vault-broker"]
ENTRYPOINT ["vault-broker"]
CMD ["serve", "--bw"]
