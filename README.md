# Omni Cache Proxy

Stateless, multi-replica software distribution cache and forwarding proxy written in Rust with an embedded React (`Vite+` / `rust-embed`) management console, powered by `aioduct` for outbound HTTP and S3/RustFS for shared sharded CAS storage.

## Capabilities

- **Twenty Protocol-Aware Upstreams:**
  - **crates.io** (`/cargo/<route>/index/`): Cargo sparse index + per-replica `config.json` `dl` rewriting + SHA-256 verified `.crate` caching.
  - **PyPI** (`/pypi/<route>/simple/`): PEP 503 HTML & PEP 691 JSON `Vary: Accept` separation, PEP 658/714 `.metadata` sidecars, and HMAC-SHA256 sealed path-segment file tokens (`/pypi/<route>/files/<sealed_token>/<filename>`) with dual-key `kid` rotation.
  - **APT** (`/apt/<route>/` & dedicated `listeners.apt_forward`): Dual-mode Debian/Ubuntu caching (Rewrite URL + HTTP forward-proxy absolute-form with optional `Proxy-Authorization` stripping + controlled HTTPS `CONNECT` pass-through), pure-Rust OpenPGP `InRelease` signature & `Valid-Until` verification, bounded streaming `Packages` parsing (plain/gzip/xz/zstd, anti-decompression-bomb), and forced `0s` revalidation for security routes.
  - **GitHub Proxy** (`/github/<route>/{git,api,raw,web,url,prefix,lfs-obj}`): Smart HTTP Git (`info/refs` & `git-upload-pack` pass-through; `git-receive-pack` blocked `403`), encrypted+HMAC sealed Git LFS actions with `kid` rotation, live visibility revalidation on Release/Archive/Raw/REST, pagination `Link` rewriting, allowlisted scheme-free `/url/<host>/<path>`, and strict early credential isolation (`Authorization`/`Cookie` -> `private-pass-through`).
  - **Go Module Proxy** (`/go/<route>/`): GOPROXY protocol (`/@v/list`, `/@latest`, `/@v/<ver>.{info,mod,zip}`), JSON & ZIP magic validation, optional `sumdb` pass-through.
  - **npm Registry** (`/npm/<route>/`): Packument `Vary: Accept` separation (corgi vs full), `dist.tarball` rewriting, and SRI `sha512` / `shasum` `sha1` verification on tarballs.
  - **Alpine APK** (`/apk/<route>/`): Signed `APKINDEX.tar.gz` parsing (bounded anti-bomb caps) and `.apk` checksum verification.
  - **RPM / DNF** (`/rpm/<route>/`): `repomd.xml` + optional OpenPGP `repomd.xml.asc` verification, bounded `primary.xml.gz` parsing, and SHA-256 `.rpm` verification.
  - **Pacman / Arch** (`/pacman/<route>/`): Sync database `.db`/`.files` (gzip/xz/zstd) bounded `desc` parsing, `.sig` pass-through/caching, and SHA-256 package verification.
  - **Generic Git Smart HTTP** (`/git/<route>/`): Read-only Smart HTTP (`info/refs` cached + `git-upload-pack` streamed pass-through; `git-receive-pack` blocked `403`).
  - **Static Releases** (`/releases/<route>/`): `SHASUMS256.txt` (+ optional OpenPGP `.asc`) and sidecar `.sha256` manifest verification for toolchains such as Node.js and Rustup.
  - **Conda Channels** (`/conda/<route>/`): `repodata.json` / `repodata.json.zst` bounded parsing and SHA-256 `.conda` / `.tar.bz2` artifact verification.
  - **Maven 2 / Gradle** (`/maven/<route>/`): `maven-metadata.xml` revalidation, `.sha256`/`.sha1` sidecar verification, optional detached OpenPGP `.asc` verification, and snapshot vs immutable release handling.
  - **OCI Distribution / Docker Registry v2** (`/v2/`, `/v2/<route>/...`, `/oci/<route>/v2/...`): Anonymous Bearer WWW-Authenticate handshake (never forwarding auth to CDN blob redirects), `Vary: Accept` tag manifests, SHA-256 content-addressed manifest & blob digest verification, private credential pass-through, and write/push operations blocked `403`.
  - **RubyGems** (`/rubygems/<route>/`): Bundler Compact Index (`/names`, `/versions`, `/info/<gem>`) + legacy Marshal indices (`specs.4.8.gz`, `quick/Marshal.4.8/*.gemspec.rz`), byte-for-byte `.gem` SHA-256 verification against `/info/<gem>`, private credential pass-through, and push blocked `403`.
  - **Nix Binary Cache** (`/nix/<route>/`): `/nix-cache-info`, Ed25519 `.narinfo` signature verification (`trusted_public_keys`), content-addressed Nix base32 / hex SHA-256 `/nar/*` verification, `/realisations/*.doi` & `/log/*.drv`, private pass-through, and upload blocked `403`.
  - **Dart Pub** (`/pub/<route>/`): Hosted Pub v2 API (`/api/packages/<pkg>`, `/advisories`) with per-replica `archive_url` rewriting, byte-for-byte `archive_sha256` verification on `.tar.gz` archives, private pass-through, and `dart pub publish` blocked `403`.
  - **CRAN / Bioconductor** (`/cran/<route>/`): Source & binary `contrib` indices (`PACKAGES{,.gz,.rds}`) with anti-bomb bounds, byte-for-byte RFC 1321 `MD5sum` verification on `.tar.gz`/`.tgz`/`.zip` packages, historical `Archive/` caching, private pass-through, and write blocked `403`.
  - **NuGet v3** (`/nuget/<route>/`): Service Index (`v3/index.json`) discovery with per-replica resource URL rewriting (`PackageBaseAddress/3.0.0`, `RegistrationsBaseUrl`), FlatContainer `.nupkg` verification via upstream `x-ms-meta-SHA512` / `Content-MD5` + ZIP magic, `.nuspec` & registration metadata caching, private pass-through, and push blocked `403`.
  - **Helm Chart Repository** (`/helm/<route>/`): `index.yaml` parsing with per-replica chart URL rewriting, byte-for-byte SHA-256 verification against `index.yaml` `digest:` + gzip magic validation on `.tgz` archives, `.tgz.prov` provenance support, private pass-through, and write blocked `403`.
- **Shared Sharded CAS Storage (`RustFS` / S3):**
  - Fixed-shard CAS ledger (`If-None-Match: *` / `If-Match: <etag>`), mutually exclusive byte accounting (`reserved`, `published`, `retiring`, `quarantined`), `Absent` ABA protection, `storage_epoch` fencing, and stateless write-path spooling (`storage.cache_dir`).
- **Security & Operations:**
  - Data plane supports `open` (network-controlled) and native `mtls` (`rustls` client-certificate verification); URL path-segment access tokens are never used.
  - Dedicated management listener with `OCP-Authorization` (or `Authorization: Bearer`), `/healthz`, `/readyz` (reports `cache_status: degraded` without taking down pass-through traffic during storage outages, and flips to `503 Service Unavailable` during graceful drain), Prometheus `/metrics` (exporting `ocp_ecosystem_requests_total{ecosystem,surface}` for all 20 ecosystems), scoped async manual refresh (`Idempotency-Key` + `?wait=true`), and manual/periodic shard GC (`POST /admin/api/gc`).
  - Production container & Kubernetes ergonomics: built-in `omni-cache-proxy healthcheck` CLI probe (no `curl` required), `*_FILE` secret mounts, `OCP_STRICT_SECRETS=1`, least-privilege `OCP_ADMIN_SCOPED_TOKENS`, graceful `SIGTERM`/`SIGINT` draining, Kubernetes Helm Chart ([`deploy/helm/omni-cache-proxy/`](deploy/helm/omni-cache-proxy/)), Prometheus/Grafana observability pack ([`deploy/observability/`](deploy/observability/)), and [Production Operations Runbook](docs/PRODUCTION_RUNBOOK.md).
  - SSRF protection blocks loopback, RFC 1918/ULA, link-local, and cloud metadata IPs at every redirect hop with IP-pinned outbound dialing (`force_addr`).

## Linux releases

[CI and release](.github/workflows/ci.yml) tests read-only containers against
RustFS on native Linux runners. On full builds, [cargo-dist](dist-workspace.toml)
packages the executable from each running container and builds a shell
installer from both manifests. CI exercises the installer against the local
archives and retains the release packages for seven days.

Prepare a release by updating the version in `Cargo.toml`, `Cargo.lock`,
[`dist.toml`](dist.toml), the console package and lockfile, the Compose image,
the Helm chart and the examples below. Preview the files with
`dist plan --tag 0.1.0`. Use the exact package version as the Git tag,
for example `0.1.0`. The tagged commit
must be reachable from `main`.
The tag workflow publishes its tested artifacts without rebuilding them.

| Artifact | Location for `0.1.0` |
| --- | --- |
| Linux executable, sample configuration and notices | [GitHub Releases](https://github.com/adamcavendish/omni-cache-proxy/releases) · `omni-cache-proxy-{x86_64,aarch64}-unknown-linux-gnu.tar.gz` |
| Shell installer and cargo-dist manifest | GitHub Releases · `omni-cache-proxy-installer.sh` and `dist-manifest.json` |
| Kubernetes image for both architectures | `ghcr.io/adamcavendish/omni-cache-proxy:0.1.0` |
| Helm chart | GitHub Releases · `omni-cache-proxy-0.1.0.tgz` |

Install CA certificates and liblzma before running the installer. It selects
the archive for your CPU and checks glibc compatibility. Release builds target
GitHub's current Ubuntu runners. The minimum glibc version can change between
releases. Use the container image if your host has an older glibc.

```sh
curl -fsSL https://github.com/adamcavendish/omni-cache-proxy/releases/download/0.1.0/omni-cache-proxy-installer.sh -o install.sh
sh install.sh
```

The chart uses the same version as the image tag. Before deploying, set
your public URL, storage endpoint and existing Secret as described in the
[operations runbook](docs/PRODUCTION_RUNBOOK.md). Check GHCR package visibility
on first publication and configure `imagePullSecrets` for private pulls.

## Quickstart

### 1. Build UI & Release Binary

We support only the latest stable Rust release, with no fixed minimum version.
Local Cargo and `just` commands use your active toolchain. CI checks compiler
compatibility.

```bash
just ui-install
just release-build
```

The release binary embeds `apps/admin/dist/` via `rust-embed` and runs without Node.js or any external static asset directory.
Release builds strip symbols to reduce binary size. For profiling with function
names, use `CARGO_PROFILE_RELEASE_STRIP=none just release-build`.

### 2. Validate Configuration & Run

```bash
./target/release/omni-cache-proxy validate-config --config config.example.toml

OCP_S3_ACCESS_KEY=omniadmin \
OCP_S3_SECRET_KEY=omniadminsecret \
OCP_ADMIN_READ_TOKEN=read-secret \
OCP_ADMIN_REFRESH_TOKEN=refresh-secret \
OCP_SIGNING_KID=k1 \
OCP_SIGNING_KEY=replace-with-random-secret \
./target/release/omni-cache-proxy serve --config config.example.toml
```

### 3. Dual-Replica Compose, Kubernetes Helm Chart & Observability

Compose uses the published image by default. To run a local Linux release
build, follow the [Compose guide](deploy/compose/README.md).

```bash
# Local dual-replica Compose (all 20 upstreams + hardened read-only containers)
docker compose -f deploy/compose/docker-compose.yml up

# Include Prometheus + pre-provisioned Grafana dashboard (http://127.0.0.1:3000)
docker compose -f deploy/compose/docker-compose.yml --profile observability up

# Kubernetes deployment via Helm Chart (see docs/PRODUCTION_RUNBOOK.md)
helm upgrade --install omni-cache-proxy deploy/helm/omni-cache-proxy \
  --namespace cache-proxy --create-namespace
```

## Console

Open the **admin listener** of a release build (by default [http://127.0.0.1:9090](http://127.0.0.1:9090)). For development, run `just ui-dev` after `just ui-install`. The Vite+ server forwards API requests to port 9090. Debug Rust builds serve the API only.

1. Explore the read-only sample without credentials. The preview makes no admin API calls. **Guide** explains how to get a first cache hit. Switch between English and 简体中文 without losing edits.
2. Select **Connect** and enter a management token. The browser stores a successful token in this tab's session storage. **Disconnect** clears it. Use a private network and a trusted TLS endpoint for remote access.
3. In **Client setup**, choose one of 20 ecosystems and a configured route. Edit the examples, then copy the generated commands or download a configuration file where offered. Run verification on the client. The wizard never runs shell commands or edits the server. Supply client credentials or mTLS material separately.
4. In **Cache**, reload after a request. Search public resource names or filter by ecosystem and route. Select an object to inspect its type, size, generation and expiry. On supported package indexes, select a version to generate a pinned client command. An index listing a version does not prove that its archive has been fetched.
5. **Operations** separates the current replica's request counters and refresh jobs from shared storage accounting. A route-scoped token can refresh specific resources. Collection requires `gc:*` or `*` and affects all shards. Both actions require confirmation in the UI.

### Pre-release API changes

The console and admin API ship together. Refresh the browser after replacing the binary. The 20 per-ecosystem page endpoints have been removed. The overview response has a new shape. Data-plane client URLs are unchanged. Rust callers now use `RunningReplica.adapters` to reach individual adapters.

Every route below is relative to `/admin/api` and requires a management token. Supply `OCP-Authorization` (or the configured header) or `Authorization: Bearer …`. Write scopes restrict mutations. **Every valid admin token has read access to all routes, inventory and job history.**

| Request | Response or action |
| --- | --- |
| `GET /overview` | `routes[]` with client endpoints, policy and `can_refresh`, plus `can_gc`, `cache`, `metrics`, per-ecosystem `surfaces` and 50 recent `jobs`. |
| `GET /cache` | Up to 50 live published objects per page. Optional `ecosystem`, `route`, case-insensitive ASCII substring `q` (up to 256 bytes) and opaque `cursor` from `next`. Reset the cursor when filtering. |
| `GET /cache/{shard}/{generation}/versions` | Up to 500 distinct version strings from a supported public index up to 2 MiB. Unavailable or expired generations return 404. Storage or integrity failures return 503. |
| `POST /refresh` | Submit one route and 1–256 resource names or paths. See the CI example below. GitHub requires live validation and has no manual refresh. |
| `GET /refresh/{id}` | Current job status and per-resource results on the same replica. |
| `POST /gc` | Retire expired entries and collect eligible objects. Inspect `failed_shards` even on HTTP 200. |

Inventory scans each shard once per page. Concurrent changes can affect pagination. Check `unreadable_shards` for incomplete results. Active reservations, expired entries and objects pending deletion affect capacity but do not appear as live rows. Labels on new public entries exclude query strings, headers and opaque GitHub paths. Older entries with only a key hash appear without a label until republished. Only Cargo sparse, npm, PyPI JSON, NuGet flat-container and Dart Pub indexes support version inspection. Versions come from integrity-checked cached data. The admin API exposes no raw object download.

A refresh accepts an optional `Idempotency-Key` (1–256 bytes). Reusing a key with the same token and identical request returns the existing job. A different payload returns 409. Each replica admits 16 active jobs (429 when full), retains up to 128 jobs including active jobs, and evicts completed records and keys together. Neither keys nor job IDs survive a restart. Pin retries and status requests to the same replica. With `?wait=true`, the default wait is 30 seconds and the maximum is 120. A timeout returns the current state and leaves the worker running. Always inspect `status` and `results`.

## Client Usage Snippets

- **Cargo (`.cargo/config.toml`):**
  ```toml
  [source.crates-io]
  replace-with = "omni-default"

  [source.omni-default]
  registry = "sparse+https://cache.internal.example.com/cargo/default/index/"
  ```
- **pip:**
  ```bash
  pip --no-cache-dir download --index-url https://cache.internal.example.com/pypi/default/simple/ <pkg>==<ver>
  ```
- **APT (Rewrite URL `deb822 .sources`):**
  ```text
  Types: deb
  URIs: https://cache.internal.example.com/apt/debian/
  Suites: bookworm
  Components: main
  Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
  ```
- **APT (HTTP Forward Proxy):**
  ```text
  Acquire::http::Proxy "http://proxy-host:3142";
  ```
- **GitHub Proxy:**
  ```bash
  git clone https://cache.internal.example.com/github/default/git/<owner>/<repo>.git
  curl -fsSL https://cache.internal.example.com/github/default/raw/<owner>/<repo>/<ref>/<path>
  ```
- **Go / npm / Maven / OCI / RubyGems / Nix / Dart Pub / CRAN / NuGet / Helm:**
  ```bash
  GOPROXY="https://cache.internal.example.com/go/default,direct" go mod download
  npm --registry=https://cache.internal.example.com/npm/default/ install
  oras manifest fetch cache.internal.example.com/ghcr/<repo>:<tag>
  gem fetch --clear-sources --source https://cache.internal.example.com/rubygems/tuna/ rack -v 1.0.0
  nix build --extra-substituters https://cache.internal.example.com/nix/nixos ...
  PUB_HOSTED_URL="https://cache.internal.example.com/pub/tuna" dart pub get
  Rscript -e 'options(repos=c(CRAN="https://cache.internal.example.com/cran/tuna")); install.packages("ggplot2")'
  dotnet nuget add source https://cache.internal.example.com/nuget/nugetorg/v3/index.json --name omni-nugetorg
  helm repo add omni-jetstack https://cache.internal.example.com/helm/jetstack && helm pull omni-jetstack/cert-manager
  ```
- **Scoped CI Manual Refresh:**
  ```bash
  curl -fsS -X POST "http://127.0.0.1:9090/admin/api/refresh?wait=true&timeout_secs=30" \
    -H "OCP-Authorization: $OCP_ADMIN_REFRESH_TOKEN" \
    -H "Idempotency-Key: ci-build-123" \
    -H "Content-Type: application/json" \
    -d '{"ecosystem":"crates_io","route_id":"default","resources":["serde","tokio"]}'
  ```

### Cargo mirrors with download redirects

A sparse registry can serve the index itself and redirect crate downloads to
one or more CDNs. For example, this route allows both hops observed on SJTUG.

```toml
[routes.crates_io.sjtug]
upstream_index_url = "https://mirror.sjtu.edu.cn/crates.io-index/"
upstream_download_url = "https://mirror.sjtu.edu.cn/crates.io/crates"
allowed_redirect_hosts = ["ftp.sjtu.edu.cn", "s3.jcloud.sjtu.edu.cn"]
revalidate_after_secs = 60
metadata_retention_ttl_secs = 86400
artifact_retention_ttl_secs = 2592000
```

Use `sparse+https://cache.internal.example.com/cargo/sjtug/index/` in Cargo.
The extra host list defaults to empty and applies only to crate downloads.
Every hop must match an index, download or listed host. Permitted ports are
80, 443 and ports explicitly configured on the two base URLs. Each hop still
undergoes address checks. The sparse index supplies the trusted checksum.
For Cargo and npm archive HEAD requests, the proxy returns the stored
length on a hit or follows redirects using HEAD on a miss. Neither path
downloads or publishes an archive body.

### GitHub archive mirror prefixes

For clients that concatenate a mirror prefix with a full URL, set
`allow_archive_prefix = true` and include `"github.com"` in
`allowed_shortcut_hosts` on the GitHub route. For example, before configuring
a Mooncake build, run

```sh
export ASCEND_GITHUB_MIRROR_URLS='https://cache.internal.example.com/github/default/prefix/'
```

Keep the trailing slash. The data listener must receive the literal
`/prefix/https://github.com/<owner>/<repo>/archive/<ref>.tar.gz` or
`.zip` path. Intermediaries must preserve repeated slashes. Use GET or HEAD,
without query parameters or credentials in the URL. The prefix supports simple
refs made of letters, digits, dots, underscores, plus signs, hyphens and slashes.
It shares the web route's cache, redirect checks, credential isolation and live
visibility checks. A HEAD follows redirects without filling the archive
cache. A change of scheme, host or port strips credentials for the rest
of the redirect chain. The prefix is disabled by default. The independent
`allow_url_shortcut` setting still controls scheme-free `/url/<host>/<path>`.

Upgrade all replicas before adding either new configuration field. Older
binaries reject unknown fields. Remove them before rolling back.

### npm metadata, provenance and counters

A locked install can request a tarball before its package metadata. If the
registry returns 429 or 503 during the metadata lookup, the client receives
that status and a valid `Retry-After` when provided. Missing packages and
files return 404. If the registry metadata is incomplete and the proxy
cannot establish whether the file exists, it returns 502. Failed lookups
stop before the tarball download.

GET and HEAD on `/npm/<route>/-/npm/v1/attestations/<package>@<version>`
use the configured registry, including for scoped package names. The proxy
forwards the attestation response without shared storage or signature
verification. A registry 404 stays a 404. Write methods remain blocked.

For npm, `ocp_requests_total` counts one outcome per completed, recognized
client read. The `error` outcome currently covers npm 4xx/5xx responses only.
The bundled hit-rate panels count direct and revalidated hits over those
hits plus full fetches. Pass-through requests and errors are excluded.
A metadata response that cannot be published counts as pass-through.
A manual refresh reports failure if either metadata variant cannot be
published or revalidated.
`ocp_npm_origin_operations_total` (by `packument`, `tarball` or `attestations`)
tracks logical upstream attempts separately, including internal metadata
reads and manual refreshes. A redirect chain counts once. A cold tarball
followed by a direct hit can therefore produce two upstream operations,
two client outcomes and a 50% hit rate.

## Testing

Rust formatting, Clippy and rustdoc run in parallel with the unit and RustFS
integration tests, the console checks and the deployment checks. CI uses
the latest stable Rust, Clang and mold, with separate dependency caches for
each job and architecture. The console runs once on Node.js LTS with the npm
version from its package manifest. Each Linux runner embeds the same console
artifact in its release binary. Docker only assembles the runtime image.

| Trigger | Linux checks |
| --- | --- |
| Every pull request to `main` | AMD64 release build and read-only image smoke test against RustFS |
| PRs touching CI, build inputs, packaging or deployment | Full AMD64 and ARM64 builds, release unit tests, image smoke tests, archives and installer |
| Push to `main` or a numeric release tag | Same full checks. Only a matching release tag reachable from `main` can publish. |

CI treats local lint warnings as errors. To run tests with the same
policy, use `CARGO_BUILD_WARNINGS=deny cargo test --locked`. This keeps the
dependency cache reusable when switching between regular and strict tests.

```bash
just ci
# Live RustFS integration & storage probes (single-node or multi-node cluster):
RUSTFS_ENDPOINT=http://127.0.0.1:19000 \
RUSTFS_TEST_ENDPOINT=http://127.0.0.1:19000 \
RUSTFS_ACCESS_KEY=omniadmin RUSTFS_SECRET_KEY=omniadminsecret \
RUSTFS_TEST_ACCESS_KEY=omniadmin RUSTFS_TEST_SECRET_KEY=omniadminsecret \
just test-rustfs
```

With the same RustFS environment exported, run the integration suite as CI
does with `cargo nextest run --locked --test integration --run-ignored all --test-threads 1 --no-tests fail`.
