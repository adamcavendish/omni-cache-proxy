# Client setup and cache behavior

For a local test, follow the [two-replica quickstart](../README.md#quickstart).
Open **Client setup** on the private admin listener and select a configured
client and route. Copy the route address or the generated command. The
address comes from the deployment's `public_base_url`. It must be reachable
from the client. A Kubernetes Service name usually resolves only inside
the cluster. Forwarding the console port does not forward client traffic.
Supply client certificates or upstream credentials separately. Keep admin
tokens out of package manager configuration.

## Route reference

The paths below use route IDs from [config.example.toml](../config.example.toml).
For example, `[routes.apt.debian]` maps `/apt/debian/` to a specific upstream,
keyring and cache policy. A deployment can have several routes for one
ecosystem. The [Helm defaults](../deploy/helm/omni-cache-proxy/values.yaml)
enable a subset.

| Client or source | Example path | What the proxy does |
| --- | --- | --- |
| Cargo | `/cargo/default/index/` | Rewrites `config.json` download URLs and checks each cached `.crate` against the sparse index SHA-256. |
| pip / PyPI | `/pypi/default/simple/` | Uses the format returned by the index when the client accepts it. Keeps HTML and JSON separate, including when pip falls back to HTML. Rewrites file links to sealed references under `/pypi/default/files/` and serves `.metadata` sidecars. |
| npm | `/npm/default/` | Separates full and abbreviated metadata, rewrites `dist.tarball` and checks SHA-512 integrity or the SHA-1 `shasum`. |
| Go modules | `/go/default` | Serves version lists, `@latest`, `.info`, `.mod` and `.zip`. Checksum database forwarding is optional. |
| Maven / Gradle | `/maven/central` | Revalidates metadata, distinguishes snapshots from releases and checks SHA-256 or SHA-1 sidecars. Supports optional OpenPGP signatures. |
| RubyGems / Bundler | `/rubygems/tuna/` | Supports Compact Index and legacy Marshal indexes. Checks `.gem` files against Compact Index SHA-256 values. |
| Dart Pub | `/pub/tuna` | Rewrites Hosted Pub v2 archive links and checks `archive_sha256`. |
| NuGet v3 | `/nuget/nugetorg/v3/index.json` | Rewrites service index resources for flat containers and registration. Checks package ZIP headers and upstream SHA-512 or MD5 metadata. |
| Debian / Ubuntu APT | `/apt/debian/` | With the route keyring, verifies signed `InRelease` metadata and parses `Packages` for package digests. Security routes always revalidate metadata. |
| Alpine APK | `/apk/alpine` | Reads signed `APKINDEX.tar.gz` files and checks package checksums. |
| RPM / DNF | `/rpm/elrepo` | Reads `repomd.xml` and primary metadata, supports optional OpenPGP verification and checks RPM SHA-256 values. |
| Pacman | `/pacman/archlinux` | Reads sync databases, handles detached signatures and checks package SHA-256 values. |
| Nix | `/nix/nixos` | Verifies `.narinfo` Ed25519 signatures with configured keys and checks NAR downloads against SHA-256 digests. |
| Conda | `/conda/anaconda` | Parses JSON or Zstandard repository metadata and checks SHA-256 for `.conda` and `.tar.bz2` files. |
| CRAN / Bioconductor | `/cran/tuna` | Serves source and binary indexes, packages and historical archives. Uses the index's `MD5sum` field. |
| OCI / Docker | `/v2/ghcr/` | Negotiates anonymous bearer access, separates manifest media types and verifies SHA-256 digests. Private pulls bypass the shared cache. |
| Helm | `/helm/jetstack` | Rewrites chart links in `index.yaml`, validates chart digests and supports `.tgz.prov` files. |
| GitHub | `/github/default/` | Rechecks visibility for public downloads and REST reads. Mirrors public Git objects and forwards authenticated requests. Rewrites pagination and Git LFS actions. |
| Git Smart HTTP | `/git/tuna/` | Can cache `info/refs` on this route. Mirrors public Git objects and blocks `git-receive-pack`. |
| Static releases | `/releases/nodejs` and `/releases/rustup` | Supports `SHASUMS256.txt`, optional detached signatures and `.sha256` sidecars. Use `require_manifest_match` to require a matching digest. |

Keep the client's own integrity and signature checks enabled. For example,
a signed APT index gives the proxy a trusted digest for a package, and
`apt-secure` still checks the repository on the client.

## Client examples

Substitute your public proxy address for `cache.internal.example.com`.
The examples use TLS. The [README](../README.md#connect-a-client) also has
commands for the loopback-only Compose setup.

### Cargo, pip and npm

In `.cargo/config.toml`, keep both the `sparse+` prefix and trailing slash.

```toml
[source.crates-io]
replace-with = "omni-default"

[source.omni-default]
registry = "sparse+https://cache.internal.example.com/cargo/default/index/"
```

Run `cargo fetch` from a project with a manifest. For Python and Node.js, use
a per-command registry override.

```sh
python3 -m pip download --no-cache-dir --no-deps \
  --index-url https://cache.internal.example.com/pypi/default/simple/ idna==3.10
npm ci --registry=https://cache.internal.example.com/npm/default/
```

Use HTTPS for remote pip indexes. By default, pip ignores plain HTTP
indexes on Kubernetes Service names even when the client can reach them.
Loopback addresses work for local testing.

pip can use an HTML-only Simple index even when it prefers JSON. A client
that accepts only JSON gets HTTP 406 from that route. On upgrade, the proxy
refetches project indexes to avoid reusing incorrectly labeled pages.
Cached distributions and metadata sidecars keep their existing keys.

On a cold download, pip starts receiving data while the proxy is still
reading from the origin. When the index supplies a trusted SHA-256 digest,
the proxy holds the final byte until verification succeeds. A failed check
interrupts the download and leaves no cache entry.

Overlapping requests for the same public file on one replica can share a
download, including a retry within two seconds of the last disconnect.
A successful download can finish before the cache write. Other replicas
can reuse the file once publication succeeds.

### APT

Choose one of two ways to connect. To rewrite a Debian source, use a
`.sources` entry like this one. Check the suite and client keyring first.
Mount the trusted archive keyring at the route's `keyring_path` on the proxy
for server-side verification. Configure security updates separately.

```text
Types: deb
URIs: https://cache.internal.example.com/apt/debian/
Suites: bookworm
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
```

To retain your existing HTTP sources, point APT at the dedicated forward
listener in `/etc/apt/apt.conf.d/`. Use its published port (`3141` for local
replica A) and a host reachable from the client.

```text
Acquire::http::Proxy "http://proxy-host:3142";
```

The listener strips `Proxy-Authorization` after checking it when configured.
HTTPS through `CONNECT` is an opaque tunnel. To cache packages over HTTPS,
use a rewritten source URL.

### GitHub

```sh
git clone https://cache.internal.example.com/github/default/git/octocat/Hello-World.git
curl -fsSL https://cache.internal.example.com/github/default/raw/octocat/Hello-World/master/README
```

Use **Client setup** to convert repository, raw, release, archive and REST
URLs. The corresponding prefixes are `git/`, `raw/`, `web/` and `api/`.
A route can also allow `url/<host>/<path>` for selected hosts. Install
Git LFS before cloning repositories that use it. The proxy seals LFS object
actions under `lfs-obj/`. Send private credentials through the client's
credential helper or authorization header.

### Read-only Git mirrors

The GitHub Git and generic Git routes automatically share anonymous Git
protocol v2 objects within each configured upstream and route. Keep using
your existing clone URL. To rewrite GitHub URLs for a pinned checkout,
including submodules, run the following in a Git repository with a GitHub
origin. Set `BASE` to the proxy and `COMMIT` to the full commit ID.

```sh
rewrite="url.${BASE%/}/github/default/git/.insteadOf"
git config "$rewrite" https://github.com/
git fetch --depth=1 --filter=blob:none --no-tags origin "$COMMIT"
git checkout --detach "$COMMIT"
git -c "$rewrite=https://github.com/" submodule update --init --recursive --depth=1 --filter=blob:none
```

Each submodule has its own mirror. The command-line rewrite reaches the
initial submodule clone as well. Keep Git LFS installed for LFS downloads.

The proxy checks anonymous access with a fresh upload-pack advertisement
before serving local objects. It forwards `ls-refs` to the upstream. Even
a warm checkout requires access to the origin for these checks. A replica
restores verified packs from shared storage into a temporary bare repository.
Native Git negotiates a fresh response using the client's wants, haves, depth
and filter. Missing objects, including lazy blobs, populate the mirror on
demand. A failed fetch such as HTTP 429 is returned to the client.

Authenticated requests, cookies, unsupported extensions, other protocol
versions and filters beyond `blob:none` bypass the mirror. The mirror uses
SHA-1 repositories. Private and non-storable responses stay outside shared
storage. Push is disabled.

### Other package managers

Run each command in the appropriate project or client environment.
For OCI, put the route after the registry hostname. The client adds `/v2/`
itself. The proxy also accepts `/oci/<route>/v2/` for direct API access.

```sh
GOPROXY=https://cache.internal.example.com/go/default go mod download
docker pull cache.internal.example.com/ghcr/oras-project/oras:v1.2.0
gem fetch --clear-sources --source https://cache.internal.example.com/rubygems/tuna/ rack -v 3.1.8
nix build --extra-substituters https://cache.internal.example.com/nix/nixos nixpkgs#hello
PUB_HOSTED_URL=https://cache.internal.example.com/pub/tuna dart pub get
Rscript -e 'options(repos=c(CRAN="https://cache.internal.example.com/cran/tuna")); install.packages("ggplot2")'
dotnet nuget add source https://cache.internal.example.com/nuget/nugetorg/v3/index.json --name omni-nugetorg
helm repo add omni-jetstack https://cache.internal.example.com/helm/jetstack
helm pull omni-jetstack/cert-manager
```

## Mirror configuration

The following Cargo and GitHub options are available in `0.1.1` and later.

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

## npm metadata, provenance and counters

A locked install can request a tarball before its package metadata.
Starting in `0.1.1`, the proxy forwards the registry's 429 or 503 status
and any valid `Retry-After` header from that lookup. Missing packages
and files return 404. If the registry metadata is incomplete and the
proxy cannot establish whether the file exists, it returns 502. Failed
lookups stop before the tarball download.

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
