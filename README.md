<h1 align="center">
  <img src="apps/admin/public/logo.svg" width="88" height="88" alt=""><br>
  Omni Cache Proxy
</h1>

<p align="center">
  A shared dependency cache for CI runners and developer machines.
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="docs/CLIENTS.md">Client setup</a> ·
  <a href="docs/ADMIN_API.md">Admin API</a> ·
  <a href="docs/PRODUCTION_RUNBOOK.md">Operations</a> ·
  <a href="https://github.com/adamcavendish/omni-cache-proxy/releases">Releases</a>
</p>

Omni Cache Proxy lets builds share packages even when every CI runner starts
with an empty disk. Point Cargo, pip, npm or another supported client at the
proxy. Once one replica caches a package, any replica can serve it from
the same S3 bucket or RustFS instance.

The proxy supports [20 ecosystems](docs/CLIENTS.md#route-reference). Each
has its own rules for verifying downloads, refreshing indexes and forwarding
requests. A single Rust binary serves clients and an embedded web console
on separate ports.

## Quickstart

The [local stack](deploy/compose/README.md) runs two proxy replicas and
RustFS on loopback using the `0.1.3` image and demo credentials.
Run these commands from the repository root with a version of Docker
Compose that supports `--wait` and curl 7.71 or later. The probe retries
while RustFS starts.

```sh
cd deploy/compose
docker compose up -d rustfs
curl -fsS --retry 15 --retry-all-errors --retry-delay 1 \
  -o /dev/null http://127.0.0.1:9000/health/ready &&
  docker compose up -d --wait
```

Ask both replicas for the Cargo sparse index entry for `serde`. Run the
requests together so they fall within the route's 60-second reuse window.

```sh
for port in 8081 8082; do
  curl -fsS -D - -o /dev/null \
    "http://127.0.0.1:$port/cargo/default/index/se/rd/serde" \
    | grep -i '^x-ocp-cache:'
done
```

On an empty cache, expect these headers in order.

```text
x-ocp-cache: origin-fill
x-ocp-cache: direct-hit
```

Replica A fetched the index from crates.io. Replica B read it from shared
storage. Both can hit on later runs. If B misses, check `/readyz` on both
admin ports for `"cache_status":"ok"`. A degraded replica can still forward
requests.

| Local endpoint | Replica A | Replica B |
| --- | --- | --- |
| Package clients | `127.0.0.1:8081` | `127.0.0.1:8082` |
| Console, admin API and metrics | [127.0.0.1:9091](http://127.0.0.1:9091) | [127.0.0.1:9092](http://127.0.0.1:9092) |
| APT forward proxy | `127.0.0.1:3141` | `127.0.0.1:3142` |

To stop the stack, run `docker compose down` from `deploy/compose`.
The RustFS volume keeps cached objects between runs.

> **Before downloading archives**, check the [Compose directory permissions](deploy/compose/README.md#archive-cache-permissions).
> If the proxy cannot write temporary files, Cargo archives bypass the cache
> and npm tarball downloads can fail with HTTP 500 even when indexes hit.

## Connect a client

For Cargo, add this source replacement to your project's `.cargo/config.toml`
and run `cargo fetch`. Keep the trailing slash on the sparse registry URL.

```toml
[source.crates-io]
replace-with = "omni"

[source.omni]
registry = "sparse+http://127.0.0.1:8081/cargo/default/index/"
```

Download a Python wheel or look up an npm package version without changing
your registry settings.

```sh
python3 -m pip download --no-cache-dir --no-deps \
  --index-url http://127.0.0.1:8081/pypi/default/simple/ idna==3.10
npm view is-number@7.0.0 version --registry http://127.0.0.1:8081/npm/default/
```

The [client guide](docs/CLIENTS.md) lists the route, integrity checks and
forwarding rules for each ecosystem. See [mirror configuration](docs/CLIENTS.md#mirror-configuration)
for Cargo download redirects and GitHub archive prefixes.

| Workload | Supported clients and sources |
| --- | --- |
| Language packages | Cargo, PyPI, npm, Go modules, Maven / Gradle, RubyGems, Dart Pub, NuGet |
| System packages | APT, Alpine APK, RPM / DNF, Pacman, Nix |
| Scientific computing | Conda, CRAN / Bioconductor |
| Containers and charts | OCI registries, Helm chart repositories |
| Source and releases | GitHub, Git Smart HTTP, static releases such as Node.js and Rustup |

## Inspect the cache

Open [replica B](http://127.0.0.1:9092) and search for `serde` in **Cache**.
Source builds open the live inventory in read-only mode. Use **Sign in**
for refresh history or maintenance. The console follows your system theme
and remembers a light or dark override.

The published 0.1.3 image still requires **Connect** and the Compose read
token (`change-me-read-token` unless overridden) to show live data.

![Read-only cache explorer showing objects from several clients](docs/images/cache-explorer.png)

- **Cache** shows live objects across replicas. An index can list a version
  before anyone downloads its archive.
- **Client setup** shows copyable addresses, commands and configuration
  files for the routes on this deployment. You run them on the client.
- **Operations** shows shared storage usage alongside this replica's counters
  and refresh jobs. CI can [refresh selected resources](docs/ADMIN_API.md#refresh-before-a-ci-build)
  before a batch of builds.

## What gets reused?

The proxy checks a Cargo archive against the sparse index before caching it.
For mutable indexes, `revalidate_after_secs` limits how long the proxy can
reuse an entry without contacting the upstream. Upstream freshness limits
can shorten that window. Retention TTLs separately control how long the
cache keeps metadata and artifacts.

GitHub checks that public downloads are still accessible before reusing them.
The GitHub and Git routes share [public Git objects](docs/CLIENTS.md#read-only-git-mirrors)
across replicas for shallow clones, partial checkouts and submodules.
Authenticated GitHub requests and APT HTTPS tunnels pass through without
populating the shared cache. The proxy does not decrypt
`CONNECT` traffic.

## Deploy

If a replica needs a proxy to reach GitHub or another upstream, configure an
[outbound CONNECT proxy](docs/PRODUCTION_RUNBOOK.md#outbound-proxies) for a
route, a set of domains or all upstreams. Connections default to direct.

The [Linux release](https://github.com/adamcavendish/omni-cache-proxy/releases/tag/0.1.3)
includes x86-64 and ARM64 binaries, a shell installer and a Helm chart.
The matching image is `ghcr.io/adamcavendish/omni-cache-proxy:0.1.3`.
See the [upgrade notes](CHANGELOG.md) and the [installation guide](docs/DEVELOPMENT.md).

Before deploying, set `public_base_url` to the address clients can reach,
use a dedicated non-versioned S3 bucket and replace the demo secrets.
Restrict client access to a trusted network or configure mTLS. Keep the
admin listener and object storage private.

- [Example configuration](config.example.toml) and [Helm values](deploy/helm/omni-cache-proxy/values.yaml)
- [Production runbook](docs/PRODUCTION_RUNBOOK.md) and [Prometheus and Grafana configuration](deploy/observability/)

## Build from source

Use the latest stable Rust, Node.js LTS, [Vite+](https://viteplus.dev/)
and [just](https://just.systems/). From the repository root, run

```sh
just ui-install
just release-build
./target/release/omni-cache-proxy validate-config --config config.example.toml
```

Release builds embed the React console and run without Node.js.
See [development and testing](docs/DEVELOPMENT.md#testing) to run the checks.
For coding standards and change-specific tests, see [Contributing](CONTRIBUTING.md).
