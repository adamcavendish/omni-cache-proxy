import type { Route } from "../model";

export function github(input: string, r: Route) {
  let u: URL;
  try {
    u = new URL(input);
  } catch {
    return null;
  }
  if (
    u.protocol !== "https:" ||
    u.port ||
    u.username ||
    u.password ||
    u.search ||
    u.hash ||
    !/^https:\/\/[^/]+\//i.test(input) ||
    /[\s\\'"\x60$]/.test(input)
  )
    return null;
  const path = u.pathname.slice(1).replace(/\/$/, "");
  if (!path || path.includes("//") || /%2f|%5c|%00/i.test(path)) return null;
  let proxy = "",
    git = false;
  if (u.host === "github.com") {
    if (/^[\w.-]+\/[\w.-]+$/.test(path)) {
      git = true;
      proxy = "git/" + path + (path.endsWith(".git") ? "" : ".git");
    } else if (/^[\w.-]+\/[\w.-]+\/(releases\/(download|latest\/download)|archive)\/.+/.test(path))
      proxy = "web/" + path;
    else return null;
  } else if (u.host === "api.github.com") proxy = "api/" + path;
  else if (u.host === "raw.githubusercontent.com" && path.split("/").length >= 4)
    proxy = "raw/" + path;
  else return null;
  const url = r.endpoint + proxy;
  const hosts = r.details.allowed_shortcut_hosts;
  const shortcut =
    !git && r.details.allow_url_shortcut && Array.isArray(hosts) && hosts.includes(u.host)
      ? r.endpoint + "url/" + u.host + "/" + path
      : undefined;
  return {
    url,
    code: git
      ? `git clone '${url}'`
      : proxy.startsWith("web/")
        ? `curl -fLO --no-clobber '${url}'`
        : `curl -fL '${url}'`,
    verify: git ? `git ls-remote '${url}' HEAD` : `curl -fsSL -D - -o /dev/null '${url}'`,
    shortcut,
  };
}
