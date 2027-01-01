# Installation, development and releases

For a local stack with RustFS and two proxy replicas, use the
[quickstart](../README.md#quickstart). For an existing S3 deployment, use
a Linux binary, a container or the Helm chart.

## Install on Linux

The [0.1.4 release](https://github.com/adamcavendish/omni-cache-proxy/releases/tag/0.1.4)
includes the following packages.

| Package | Location |
| --- | --- |
| Executable, example configuration and notices | GitHub Releases · `omni-cache-proxy-{x86_64,aarch64}-unknown-linux-gnu.tar.gz` |
| Shell installer and cargo-dist manifest | GitHub Releases · `omni-cache-proxy-installer.sh` and `dist-manifest.json` |
| Multi-architecture container | `ghcr.io/adamcavendish/omni-cache-proxy:0.1.4` |
| Helm chart | GitHub Releases · `omni-cache-proxy-0.1.4.tgz` |

Install CA certificates, liblzma and a current Git executable on the proxy host.
The installer selects the archive for your CPU and checks glibc compatibility.
Release builds target GitHub's current Ubuntu runners, so the minimum glibc
version can change between releases. Use the container image on older hosts.

```sh
curl -fsSL https://github.com/adamcavendish/omni-cache-proxy/releases/download/0.1.4/omni-cache-proxy-installer.sh -o install.sh
sh install.sh
```

## Run a single replica

Copy [config.example.toml](../config.example.toml) to `config.toml`. Set
`public_base_url` to a URL clients can reach. For a local service use
`http://127.0.0.1:8080`. The proxy generates download links from this setting.
Check the storage endpoint, bucket, enabled routes and trust files before
starting. The example expects RustFS on port `9000`.

Provide `OCP_S3_ACCESS_KEY`, `OCP_S3_SECRET_KEY` and `OCP_SIGNING_KEY`
via the environment or their `_FILE` variants. Use the same signing key
and key ID across replicas. The optional `OCP_ADMIN_READ_TOKEN` grants
read-only access to refresh history. See the
[production runbook](PRODUCTION_RUNBOOK.md) for rotation and scoped tokens.

```sh
omni-cache-proxy validate-config --config config.toml
OCP_STRICT_SECRETS=1 omni-cache-proxy serve --config config.toml
```

Open [the console](http://127.0.0.1:9090) and check
[readiness](http://127.0.0.1:9090/readyz). Validation checks the configuration
file. Readiness also reports whether the running replica can read the cache.

### Storage layout

The proxy uses [aioduct](https://crates.io/crates/aioduct) for outbound HTTP.
Replicas coordinate through a shared S3 index split into a fixed number of
shards. Conditional writes (`If-None-Match` and `If-Match`) protect concurrent
updates. Each shard accounts for reserved, published, retiring and quarantined
bytes against its budget. Adding a replica leaves the total budget unchanged.

On a conditional index write conflict (409 or 412), Omni rereads the shard
and retries within a fixed limit. If an immutable object already exists or
a write may have succeeded without a usable reply, Omni retains the charge
and quarantines any outstanding ticket. A lost publication reply alone
never authorizes deletion of the object.

An unreadable shard cannot initialize an empty index. Routes that allow
forwarding can still serve requests while storage is degraded. A failed
upstream body read before a buffered response is sent returns 502. If
streaming has already started, the reader receives an interrupted body.
Neither path publishes the incomplete object.

Give the process write access to `storage.cache_dir` for temporary files
during verification, upload and Git negotiation. Give each replica its own
directory. Persistent reads come from object storage.
The example limits individual objects to 64 MiB and concurrent fills to
512 MiB per process. See the [runbook](PRODUCTION_RUNBOOK.md) before changing
the shard layout or `storage_epoch`.

### Git mirrors

The runtime image includes Git. For native installations, make sure
`git` is on the service's PATH. The proxy uses gitoxide to create disposable
bare repositories, index packs and verify checksums, object IDs and object
syntax. Partial clones can omit referenced objects. The only Git command the
proxy runs is `git upload-pack --stateless-rpc` for local negotiation, with
transport protocols disabled. Only the proxy contacts upstream servers.
If Git or scratch space is unavailable, requests go upstream.

A repository snapshot holds up to 64 verified packfiles. Its size is bounded
by the single-object limit and half of both the shard and concurrent fill
budgets. Allow additional room within that limit for Git indexes. Each
active repository reserves twice the snapshot limit for temporary work.
A fill that cannot fit leaves the existing snapshot usable. GitHub snapshots
use `artifact_retention_ttl_secs` and generic Git snapshots use
`metadata_retention_ttl_secs`. A successful update starts a new retention
period. Expired or evicted snapshots refill on demand.

Compare `ocp_git_origin_fetches_total` and `ocp_git_origin_pack_bytes_total`
with `ocp_git_mirror_hits_total` and `ocp_git_mirror_pack_bytes_total`.
Pack bytes count protocol v2 sideband channel 1. Fetches can include
negotiation rounds without a pack and failed attempts. Client ref listings
and internal visibility probes appear separately in
`ocp_git_origin_ls_refs_total` and `ocp_git_visibility_checks_total`.

## Deploy with Helm

Create the namespace and Secret first. Override `config.publicBaseUrl`,
`config.storage`, `config.routesToml` and `secrets.existingSecret` in your
own values file. Review [the chart defaults](../deploy/helm/omni-cache-proxy/values.yaml)
for the expected keys. Set `imagePullSecrets` if the package is private.

```sh
helm upgrade --install omni-cache-proxy deploy/helm/omni-cache-proxy \
  --namespace cache-proxy --values my-values.yaml
```

## Develop locally

Omni ships as the `omni-cache-proxy` binary. The Rust library is internal
to the project and has no API stability guarantee across releases.

Use the [source build commands](../README.md#build-from-source). The project
tracks the latest stable Rust without a fixed minimum version. Cargo and
`just` use your active toolchain.

- `just ui-dev` runs Vite+ and forwards admin API requests to port 9090.
  Debug Rust builds serve the API only.
- `just release-build` builds the console and embeds `apps/admin/dist/`
  with `rust-embed`. Use `CARGO_PROFILE_RELEASE_STRIP=none just release-build`
  to retain function names for profiling.
- The [Compose guide](../deploy/compose/README.md) covers local Linux images
  and the optional Prometheus and Grafana profile.

## Testing

Run `just ui-install` before the first local check. `just ci` runs
formatting, Clippy, Rust tests, console checks, console tests and a UI build.
For the strict Rust warning policy used in CI, run
`CARGO_BUILD_WARNINGS=deny cargo test --locked`.

For the live integration suite, use an isolated RustFS test instance. Set
both pairs of test variables to credentials for that instance.

```sh
export RUSTFS_ENDPOINT=http://127.0.0.1:19000
export RUSTFS_TEST_ENDPOINT="$RUSTFS_ENDPOINT"
export RUSTFS_TEST_ACCESS_KEY="$RUSTFS_ACCESS_KEY"
export RUSTFS_TEST_SECRET_KEY="$RUSTFS_SECRET_KEY"
just test-rustfs
```

To use the CI test runner with the same environment, run

```sh
cargo nextest run --locked --test integration --run-ignored all --test-threads 1 --no-tests fail
```

[CI](../.github/workflows/ci.yml) checks the chart and package versions,
runs Rust formatting, Clippy, rustdoc and tests, and builds the console once
on Node.js LTS with the npm version from the package manifest. Native Linux
runners embed that same console bundle. Docker assembles the runtime image.

| Trigger | Linux checks |
| --- | --- |
| Ordinary pull request to `main` | AMD64 release build and read-only image smoke test against RustFS |
| PR touching CI, build inputs, packaging or deployment | Full AMD64 and ARM64 builds, release unit tests, image smoke tests, archives and installer |
| Push to `main` or a numeric release tag | Same full checks. Publication requires a matching tag reachable from `main`. |

## Publish a release

Update the version in `Cargo.toml`, `Cargo.lock`, [dist.toml](../dist.toml),
the console package and lockfile, the Compose image, the Helm chart and
versioned examples in the README and this guide. Add a version heading
and upgrade notes to the [changelog](../CHANGELOG.md). Preview the files with
`dist plan --tag 0.1.4`, substituting the new version. Use the exact version
as the tag, without a `v` prefix.

On full builds [cargo-dist](../dist-workspace.toml) packages the executable
from each running container. CI builds the installer from both manifests,
tests it against local archives and retains the packages for seven days.
The tag workflow publishes the tested artifacts without rebuilding them.
