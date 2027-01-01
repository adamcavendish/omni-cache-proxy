export const clients = {
  crates_io: ["Cargo", "crates.io", "serde, tokio"],
  pypi: ["pip", "PyPI", "six, requests"],
  npm: ["npm", "npm", "react, @types/node"],
  apt: ["APT", "APT", "noble, bookworm"],
  github: ["GitHub", "GitHub", ""],
  go_proxy: ["Go", "Go modules", "golang.org/x/sys"],
  apk: ["apk", "Alpine APK", "v3.21/main/aarch64"],
  rpm: ["DNF / YUM", "RPM", "elrepo/el9/x86_64"],
  pacman: ["Pacman", "Arch Linux", "core/os/x86_64/core.db"],
  git: ["Git", "Git HTTP", "linux.git"],
  releases: ["curl", "Releases", "v22.14.0/SHASUMS256.txt"],
  conda: ["Conda", "Conda", "pkgs/main/noarch"],
  maven: ["Maven / Gradle", "Maven", "org/slf4j/slf4j-api"],
  oci: ["Docker / ORAS", "OCI", "library/alpine:latest"],
  rubygems: ["Bundler / gem", "RubyGems", "rack, rails"],
  nix: ["Nix", "Nix", "nix-cache-info"],
  pub: ["Dart / Flutter", "Dart Pub", "path, http"],
  cran: ["R", "CRAN", "src/contrib"],
  nuget: ["dotnet", "NuGet", "newtonsoft.json"],
  helm: ["Helm", "Helm", "index.yaml"],
} as const;
export type Ecosystem = keyof typeof clients;
export const ecosystems = Object.keys(clients) as Ecosystem[];
export interface Route {
  ecosystem: Ecosystem;
  id: string;
  endpoint: string;
  upstream: string;
  revalidate_after_secs: number;
  metadata_retention_ttl_secs: number;
  artifact_retention_ttl_secs: number | null;
  can_refresh: boolean;
  details: Record<string, boolean | number | string | string[] | null>;
}
export interface Item {
  label: { ecosystem: string; route_id: string; surface: string; resource: string } | null;
  shard: number;
  generation: number;
  size: number;
  published_at: number;
  revalidated_at: number;
  expires_at: number;
  versions_available: boolean;
}
export interface Page {
  items: Item[];
  next: string | null;
  unreadable_shards: number;
  sampled_at_secs: number;
}
export interface Job {
  refresh_id: string;
  ecosystem: string;
  route_id: string;
  created_at_secs: number;
  status: "running" | "completed" | "failed" | "partial_failed";
  results: { resource: string; outcome: "unchanged" | "updated" | "failed"; detail?: string }[];
}
export interface Sweep {
  failed_shards: number;
  total_reclaimed_objects: number;
  shards: { shard_id: number; reclaimed_objects: number; error: string | null }[];
}
export interface Summary {
  public_base_url: string;
  storage_epoch: number;
  config_revision: number;
  data_plane_auth_mode: "open" | "mtls";
  draining: boolean;
  apt_forward_addr: string | null;
  apt_proxy_auth: boolean;
  can_gc: boolean;
  routes: Route[];
  jobs: Job[];
  surfaces: [string, string, number][];
  metrics: Record<string, number>;
  cache: {
    shard_count: number;
    readable_shards: number;
    degraded: boolean;
    sampled_at_secs: number;
    total_capacity_bytes: number;
    cas_conflicts: number;
    quota_rejections: number;
    accounting: {
      reserved_bytes: number;
      published_bytes: number;
      retiring_bytes: number;
      quarantined_bytes: number;
      active_tickets: number;
      published_entries: number;
      retiring_objects: number;
      quarantined_tickets: number;
    };
  };
}

export function bytes(n: number) {
  const i = n > 0 ? Math.min(4, Math.floor(Math.log(n) / Math.log(1024))) : 0;
  return (n / 1024 ** i).toFixed(i ? 1 : 0) + " " + ["B", "KiB", "MiB", "GiB", "TiB"][i];
}
export function duration(s: number) {
  if (s >= 86400 && s % 86400 === 0) return s / 86400 + "d";
  if (s >= 3600 && s % 3600 === 0) return s / 3600 + "h";
  if (s >= 60 && s % 60 === 0) return s / 60 + "m";
  return s + "s";
}
export function ecosystemName(eco: string) {
  return Object.hasOwn(clients, eco) ? clients[eco as Ecosystem][1] : eco;
}
export function configuredEcosystems(routes: Route[]) {
  return ecosystems.filter((e) => routes.some((r) => r.ecosystem === e));
}
export function routeKey(r: Route) {
  return r.ecosystem + ":" + r.id;
}
export function resources(raw: string) {
  return [...new Set(raw.split(/[,\s]+/).filter(Boolean))];
}
