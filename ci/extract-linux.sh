#!/usr/bin/env bash
# Run directly for image smoke tests or via cargo-dist for packaging.
set -euo pipefail

# Never leave a previous build for cargo-dist to collect after a failed probe.
if [[ -f target/image/omni-cache-proxy ]]; then
    unlink target/image/omni-cache-proxy
fi
case "$CARGO_DIST_TARGET" in
    x86_64-unknown-linux-gnu) arch=amd64 ;;
    aarch64-unknown-linux-gnu) arch=arm64 ;;
    *) exit 1 ;;
esac
image="ocp-ci:$arch"
test "$(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$image")" = "linux/$arch"
network=$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$RUSTFS_CONTAINER")
curl -fsS --retry 10 --retry-all-errors --retry-delay 1 "$RUSTFS_ENDPOINT/health/ready" >/dev/null
proxy=$(docker run -d --network "$network" --read-only --cap-drop ALL \
    --tmpfs /var/cache/omni-cache-proxy/spool:rw,noexec,nosuid,uid=10001,gid=10001 \
    -v "$PWD/deploy/compose/replica-a.toml:/etc/omni-cache-proxy/config.toml:ro" \
    -p 127.0.0.1:19090:9090 \
    -e OCP_S3_ACCESS_KEY=omniadmin -e OCP_S3_SECRET_KEY=omniadminsecret \
    -e OCP_STRICT_SECRETS=1 -e OCP_SIGNING_KEY="$(openssl rand -hex 32)" "$image")

trap 'docker rm -fv "$proxy" >/dev/null' EXIT

admin=http://127.0.0.1:19090
curl -fsS --retry 10 --retry-all-errors --retry-delay 1 "$admin/readyz" |
    jq -e '.proxy_ready and .cache_status == "ok"'
curl -fsS "$admin/" | cmp apps/admin/dist/index.html -
test "$(curl -sS -o /dev/null -w '%{http_code}' "$admin/assets/missing.js")" = 404

mkdir -p target/image
docker cp "$proxy:/usr/local/bin/omni-cache-proxy" target/image/
cmp target/release/omni-cache-proxy target/image/omni-cache-proxy
