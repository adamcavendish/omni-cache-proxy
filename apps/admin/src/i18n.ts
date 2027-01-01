import { createContext, useContext } from "react";

export type Text = (en: string, zh: string) => string;
export const language = createContext<Text>((en) => en);
export const useText = () => useContext(language);
export function timestamp(seconds: number, t: Text) {
  return new Date(seconds * 1000).toLocaleString(t("en-GB", "zh-CN"), {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}
export function relative(seconds: number, now: number, t: Text) {
  const delta = seconds - now;
  const format = new Intl.RelativeTimeFormat(t("en", "zh"), { numeric: "auto", style: "narrow" });
  for (const [unit, size] of [
    ["day", 86400],
    ["hour", 3600],
    ["minute", 60],
  ] as const) {
    if (Math.abs(delta) >= size) return format.format(Math.trunc(delta / size), unit);
  }
  return format.format(delta, "second");
}

// Keep machine identifiers available in details. Rows distinguish e.g. a
// wheel, its metadata and its project index even when the package is identical.
const kinds: Record<string, [string, string]> = {
  sparse_index: ["Sparse index", "稀疏索引"],
  sparse_config_raw: ["Registry config", "注册表配置"],
  crate_archive: ["Crate", "制品包"],
  simple_project: ["Project index", "项目索引"],
  core_metadata: ["Core metadata", "核心元数据"],
  distribution: ["Distribution", "分发包"],
  packument_raw: ["Package index", "包索引"],
  tarball: ["Tarball", "归档"],
  archive: ["Archive", "归档"],
  metadata: ["Metadata", "元数据"],
  package: ["Package", "软件包"],
  artifact: ["Artifact", "制品"],
  manifest: ["Manifest", "清单"],
  "manifest-tag": ["Tagged manifest", "标签清单"],
  "manifest-digest": ["Manifest digest", "清单摘要"],
  tags: ["Tags", "标签"],
  blob: ["Blob", "数据块"],
  index: ["Index", "索引"],
  chart: ["Chart", "Chart"],
  flat_versions: ["Version index", "版本索引"],
  service_index: ["Service index", "服务索引"],
  registration: ["Registration", "注册信息"],
  inrelease: ["InRelease", "签名索引"],
  by_hash: ["By-hash index", "按摘要索引"],
  deb_verified: ["Verified DEB", "已验证 DEB"],
  deb_etag: ["DEB (ETag)", "DEB (ETag)"],
  apkindex: ["APK index", "APK 索引"],
  repo_db: ["Repository database", "仓库数据库"],
  repo_db_sig: ["Database signature", "数据库签名"],
  package_sig: ["Package signature", "软件包签名"],
  raw_file: ["Raw file", "原始文件"],
  web_asset: ["Download", "下载文件"],
  lfs_obj: ["LFS object", "LFS 对象"],
  rest_api: ["REST API", "REST API"],
  object_mirror: ["Git object mirror", "Git 对象镜像"],
  info_refs: ["Git references", "Git 引用"],
};
export function resourceType(kind: string, t: Text) {
  return Object.hasOwn(kinds, kind) ? t(...kinds[kind]) : kind.replaceAll("_", " ");
}
