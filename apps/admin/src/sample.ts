import { ecosystems, type Ecosystem, type Route, type Summary, type Item } from "./model";

const base = "https://cache.example.org";
const now = Math.floor(Date.now() / 1000);
const paths: Record<Ecosystem, string> = {
  crates_io: "cargo/default/index/",
  pypi: "pypi/default/simple/",
  apt: "apt/ubuntu/",
  github: "github/default/",
  go_proxy: "go/default",
  npm: "npm/default/",
  apk: "apk/alpine",
  rpm: "rpm/elrepo",
  pacman: "pacman/archlinux",
  git: "git/tuna/",
  releases: "releases/nodejs",
  conda: "conda/anaconda",
  maven: "maven/central",
  oci: "oci/dockerhub",
  rubygems: "rubygems/default/",
  nix: "nix/nixos",
  pub: "pub/default",
  cran: "cran/default",
  nuget: "nuget/default/v3/index.json",
  helm: "helm/jetstack",
};
const routes = ecosystems.map((ecosystem): Route => {
  const path = paths[ecosystem];
  const id = path.split("/")[1];
  return {
    ecosystem,
    id,
    endpoint:
      ecosystem === "oci"
        ? "cache.example.org/" + id
        : (ecosystem === "crates_io" ? "sparse+" : "") + base + "/" + path,
    upstream:
      "https://" +
      ((
        {
          apt: "ports.ubuntu.com/ubuntu-ports",
          crates_io: "index.crates.io",
          pypi: "pypi.org/simple",
          npm: "registry.npmjs.org",
          github: "github.com",
        } as Record<string, string>
      )[ecosystem] ?? ecosystem + ".example.org"),
    revalidate_after_secs: ecosystem === "github" ? 0 : 300,
    metadata_retention_ttl_secs: 86400,
    artifact_retention_ttl_secs: ecosystem === "git" ? null : 2592000,
    can_refresh: false,
    details:
      ecosystem === "github"
        ? {
            allow_url_shortcut: true,
            allowed_shortcut_hosts: ["github.com", "raw.githubusercontent.com", "api.github.com"],
          }
        : {},
  };
});
const rows: [Ecosystem, string, string, number][] = [
  ["crates_io", "crate_archive", "serde/1.0.228", 83652],
  ["pypi", "distribution", "requests-2.32.5-py3-none-any.whl", 64738],
  ["npm", "tarball", "react/-/react-19.2.0.tgz", 24803],
  ["go_proxy", "zip", "golang.org/x/sys/@v/v0.35.0.zip", 2168959],
  ["apt", "deb_verified", "pool/main/o/openssl/openssl_3.0.13-0ubuntu3_arm64.deb", 1000230],
  ["crates_io", "sparse_index", "se/rd/serde", 164903],
  ["npm", "packument_raw", "react", 490122],
  ["maven", "artifact", "org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar", 69435],
  ["oci", "manifest-tag", "library/alpine:3.21", 8333],
  ["pypi", "simple_project", "requests", 96343],
  ["crates_io", "crate_archive", "tokio/1.48.0", 865830],
  ["helm", "chart", "charts/cert-manager-v1.16.0.tgz", 75402],
];
const items = rows.map(([ecosystem, surface, resource, size], i): Item => {
  const published_at =
    now - [27, 140, 320, 660, 1440, 2340, 4200, 5400, 7400, 9000, 12500, 57000][i];
  const versions_available = [5, 6, 9].includes(i);
  return {
    label: { ecosystem, resource, surface, route_id: paths[ecosystem].split("/")[1] },
    size,
    generation: 130 - i,
    shard: (i + 2) % 4,
    published_at,
    revalidated_at: published_at,
    expires_at: published_at + (versions_available ? 86400 : 2592000),
    versions_available,
  };
});
export function exampleVersions(id: number) {
  return id === 125
    ? ["1.0.226", "1.0.227", "1.0.228"]
    : id === 124
      ? ["19.1.0", "19.2.0"]
      : ["2.32.4", "2.32.5"];
}
export function examplePage(params: URLSearchParams) {
  return {
    items: items.filter(
      ({ label }) =>
        label &&
        (!params.get("ecosystem") || params.get("ecosystem") === label.ecosystem) &&
        (!params.get("route") || params.get("route") === label.route_id) &&
        Object.values(label)
          .join(" ")
          .toLowerCase()
          .includes((params.get("q") ?? "").toLowerCase()),
    ),
    sampled_at_secs: now,
    unreadable_shards: 0,
    next: null,
  };
}
export const sample: Summary = {
  public_base_url: base,
  storage_epoch: 1,
  config_revision: 4,
  draining: false,
  data_plane_auth_mode: "open",
  apt_forward_addr: "cache.example.org:3142",
  apt_proxy_auth: false,
  can_gc: false,
  routes,
  jobs: [
    {
      refresh_id: "ref-8",
      ecosystem: "crates_io",
      route_id: "default",
      status: "completed",
      created_at_secs: now - 2000,
      results: [{ resource: "serde", outcome: "updated" }],
    },
  ],
  metrics: {
    direct_hits: 821,
    revalidated_hits: 153,
    origin_full_fetches: 89,
    pass_through: 22,
    npm_errors: 3,
    integrity_failures: 0,
    origin_body_bytes: 14122866,
    cache_served_bytes: 89753232,
  },
  surfaces: [
    ["crates_io", "index", 211],
    ["crates_io", "crate", 178],
    ["pypi", "file", 94],
    ["npm", "tarball", 89],
  ],
  cache: {
    shard_count: 4,
    readable_shards: 4,
    degraded: false,
    sampled_at_secs: now,
    total_capacity_bytes: 12582912,
    cas_conflicts: 2,
    quota_rejections: 0,
    accounting: {
      published_bytes: items.reduce((n, row) => n + row.size + 192, 0),
      reserved_bytes: 711680,
      retiring_bytes: 392812,
      quarantined_bytes: 0,
      active_tickets: 2,
      published_entries: items.length,
      retiring_objects: 1,
      quarantined_tickets: 0,
    },
  },
};
