import type { Text } from "../i18n";
import type { Route } from "../model";
import type { Recipe } from "./recipes";

const packageClients = new Set(["crates_io", "pypi", "npm", "nuget", "pub"]);

export function setupLink(route: Route, pkg: string, version: string) {
  const path = "#setup/" + route.ecosystem + "/" + route.id;
  if (route.ecosystem === "git" && pkg) return path + "?" + new URLSearchParams({ repo: pkg });
  return pkg && version && packageClients.has(route.ecosystem)
    ? path + "?" + new URLSearchParams({ pkg, version })
    : path;
}

// The hash is untrusted input. Pass it through the same editable fields and
// validation as typed values before rendering any command.
export function packageRecipe(route: Route, params: URLSearchParams, t: Text): Recipe | undefined {
  const pip = route.ecosystem === "pypi";
  const pkg = params.get("pkg") ?? (pip ? "" : null);
  const version = params.get("version") ?? (pip ? "" : null);
  if (!packageClients.has(route.ecosystem) || pkg === null || version === null) return;
  const url = route.endpoint;
  const fields = [
    {
      key: "pkg",
      label: t("Package", "包名"),
      initial: pkg,
      placeholder: pip ? "six" : undefined,
      valid: route.ecosystem === "npm" ? /^(?:@[\w.-]+\/)?[a-z0-9][\w.-]*$/i : undefined,
    },
    {
      key: "version",
      label: t("Version", "版本"),
      initial: version,
      placeholder: pip ? "1.17.0" : undefined,
      valid: /^[a-zA-Z0-9][\w.+!-]*$/,
    },
  ];
  const recipe = (name: string, note: string, generate: Recipe["generate"]) => ({
    name,
    note,
    fields,
    generate,
  });
  switch (route.ecosystem) {
    case "crates_io": {
      const cargo = `cargo --config 'registries.omni.index="${url}"' info --registry omni`;
      return recipe(
        "cargo info",
        t("Read the selected crate via a temporary registry.", "通过临时注册表查看所选 crate。"),
        (v) => ({
          code: `${cargo} '${v.pkg}@${v.version}'`,
          verify: `${cargo} -vv '${v.pkg}@${v.version}'`,
        }),
      );
    }
    case "npm":
      return recipe(
        "npm pack",
        t(
          "Fetch the selected archive without running package scripts.",
          "下载所选归档，不执行包脚本。",
        ),
        (v) => ({
          code: `npm pack '${v.pkg}@${v.version}' --registry '${url}' --ignore-scripts`,
          verify: `npm view '${v.pkg}@${v.version}' version --registry '${url}'`,
        }),
      );
    case "nuget":
      return recipe(
        "NuGet CLI",
        t("Download with nuget.exe in a temporary directory.", "在临时目录中使用 nuget.exe 下载。"),
        (v) => ({
          code: `nuget install '${v.pkg}' -Version '${v.version}' -Source '${url}'`,
          verify: `nuget list '${v.pkg}' -AllVersions -Source '${url}'`,
        }),
      );
    case "pub":
      return recipe(
        "dart pub cache",
        t("Add this version to your local Pub cache.", "将此版本添加到本地 Pub 缓存。"),
        (v) => ({
          code: `PUB_HOSTED_URL='${url}' dart pub cache add '${v.pkg}' --version '${v.version}'`,
          verify: "dart pub cache list",
        }),
      );
    case "pypi":
      return recipe(
        "pip download",
        t(
          "Download a pinned distribution without installing it.",
          "下载指定版本的分发包，不会安装。",
        ),
        (v) => ({
          code: `python -m pip download --no-cache-dir --index-url '${url}' '${v.pkg}==${v.version}'`,
          verify: `python -m pip index versions '${v.pkg}' --index-url '${url}' --no-cache-dir -v`,
        }),
      );
  }
}
