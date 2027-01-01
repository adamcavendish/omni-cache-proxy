import type { Item } from "../model";

const archiveNames: Record<string, RegExp> = {
  apk: /^(.+)-(\d[^-]*-r\d+)\.apk$/,
  rpm: /^(.+)-([^-]+-[^-]+)\.[\w]+\.rpm$/,
  pacman: /^(.+)-([^-]+-\d+(?:\.\d+)?)-[^-]+\.pkg\.tar\.(?:xz|zst|gz)$/,
  helm: /^(.+?)-(v?\d+\.\d+\.\d+[\w.+-]*)\.tgz$/,
  rubygems: /^(.+?)-(\d[\w.]*)(?:-[\w.-]+)?\.gem$/,
  pypi: /^(.+?)-(\d[\w.+!]*)\.(?:tar\.gz|zip)$/,
};

// Only split established artifact layouts. An opaque name is never a guessed version.
export function identity({ label }: Item): [string, string] {
  if (!label?.resource) return ["", ""];
  const { ecosystem: eco, resource: path, surface } = label;
  const parts = path.split("/"),
    file = parts.at(-1)!;
  if (eco === "git") return [path, ""];
  if (eco === "crates_io" && surface === "crate_archive") return [parts[0], parts[1] ?? ""];
  if (eco === "npm" && surface === "packument_raw") return [path, ""];
  if (eco === "nuget" && surface === "flat_versions") return [parts[0], ""];
  if (eco === "npm" && surface === "tarball") {
    const name = path.split("/-/")[0];
    const prefix = name.split("/").at(-1) + "-";
    if (file.startsWith(prefix)) return [name, file.slice(prefix.length).replace(/\.tgz$/, "")];
  }
  if (eco === "go_proxy" && path.includes("/@v/") && file !== "list")
    return [path.split("/@v/")[0], file.replace(/\.(mod|info|zip)$/, "")];
  if (eco === "oci" && surface === "manifest-tag" && path.includes(":"))
    return [path.split(":")[0], path.split(":")[1]];
  if (eco === "pub" && parts[2] === "versions") return [parts[1], file.replace(/\.tar\.gz$/, "")];
  if (eco === "maven" && surface === "artifact" && parts.length >= 3)
    return [parts.at(-3)!, parts.at(-2)!];
  if (eco === "nuget" && file.endsWith(".nupkg") && parts.length >= 3)
    return [parts.at(-3)!, parts.at(-2)!];
  if (eco === "conda" && surface === "package") {
    const conda = file.match(/^(.+)-([^-]+)-[^-]+\.(?:conda|tar\.bz2)$/);
    if (conda) return [conda[1], conda[2]];
  }
  if ((eco === "apt" && file.endsWith(".deb")) || (eco === "cran" && surface === "package")) {
    const fields = file.replace(/\.(tar\.gz|zip|tgz)$/, "").split("_");
    if (fields.length >= 2) return [fields[0], fields[1]];
  }
  if (eco === "pypi" && /\.whl(?:\.metadata)?$/.test(file)) {
    const [name, version = ""] = file.split("-");
    return [name, version];
  }
  const format = Object.hasOwn(archiveNames, eco) && archiveNames[eco];
  const match = format && file.match(format);
  if (match) return [match[1], match[2]];
  return [file || path, ""];
}
