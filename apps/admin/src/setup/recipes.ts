import { github } from "./github";
import { packageRecipe } from "./package";
import type { Route, Summary } from "../model";
import type { Text } from "../i18n";

export interface Field {
  key: string;
  label: string;
  initial: string;
  placeholder?: string;
  valid?: RegExp;
}
export type Recipe = {
  name: string;
  file?: string;
  note: string;
  fields: Field[];
  generate: (
    values: Record<string, string>,
  ) => { code: string; verify: string; url?: string; shortcut?: string } | null;
};

const namePattern = /^[a-zA-Z0-9][a-zA-Z0-9._+-]*$/;
const pathPattern = /^(?!.*(?:^|\/)\.\.(?:\/|$))[a-zA-Z0-9][a-zA-Z0-9._+/-]*$/;
export function validFields(fields: Field[], values: Record<string, string>) {
  return fields.every((f) => (f.valid ?? namePattern).test(values[f.key] ?? ""));
}

export function recipes(r: Route, data: Summary, t: Text, query = ""): Recipe[] {
  const params = new URLSearchParams(query);
  const selected = packageRecipe(r, params, t);
  const options = defaults(r, data, t, params);
  if (!selected) return options;
  return params.has("pkg") ? [selected, ...options] : [...options, selected];
}

function defaults(r: Route, data: Summary, t: Text, params: URLSearchParams): Recipe[] {
  const url = r.endpoint;
  const id = "omni-" + r.id;
  const verificationPackage = (initial: string, valid = namePattern) => ({
    key: "pkg",
    label: t("Package to verify", "验证用包名"),
    initial,
    valid,
  });
  const path = (initial: string) => ({
    key: "path",
    label: t("Repository path", "仓库路径"),
    initial,
    valid: pathPattern,
  });
  const version = (initial: string) => ({ key: "version", label: t("Version", "版本"), initial });
  const cli = t("Terminal", "终端");
  const check = (address: string) => `curl -fsSL -D - -o /dev/null '${address}'`;
  const basic = (
    name: string,
    note: string,
    fields: Field[],
    generate: Recipe["generate"],
    file?: string,
  ): Recipe => ({ name, note, fields, generate, file });
  switch (r.ecosystem) {
    case "crates_io":
      return [
        basic(
          ".cargo/config.toml",
          t(
            "Merge this source replacement into the project configuration. Verify it in a Cargo workspace with a lockfile.",
            "将源替换配置合并到项目配置中。在已有锁文件的 Cargo 工作区中验证。",
          ),
          [],
          () => ({
            code: `[source.crates-io]\nreplace-with = "${id}"\n\n[source.${id}]\nregistry = "${url}"`,
            verify: "cargo fetch --locked -vv",
          }),
          "config.toml",
        ),
      ];
    case "pypi": {
      return [
        basic(
          "pip.conf",
          t(
            "Merge into your pip configuration. This applies to future installs.",
            "合并到 pip 配置文件中，后续安装会使用此源。",
          ),
          [verificationPackage("six")],
          (v) => ({
            code: `[global]\nindex-url = ${url}`,
            verify: `python -m pip index versions '${v.pkg}' --no-cache-dir -v`,
          }),
          "pip.conf",
        ),
      ];
    }
    case "npm":
      return [
        basic(
          ".npmrc",
          t(
            "Set the project registry. Keep authentication in the client credential store.",
            "在项目中设置注册表。认证信息请保留在客户端凭证存储中。",
          ),
          [verificationPackage("react", /^(?:@[\w.-]+\/)?[a-z0-9][\w.-]*$/i)],
          (v) => ({
            code: "registry=" + url,
            verify: `npm view '${v.pkg}' version --registry '${url}'`,
          }),
          ".npmrc",
        ),
        basic(
          "npm ci",
          t(
            "Use the proxy for one clean install in a project with package-lock.json. This replaces node_modules.",
            "在有 package-lock.json 的项目中执行一次全新安装，将替换 node_modules。",
          ),
          [],
          () => ({
            code: `npm ci --registry '${url}'`,
            verify: `npm view react version --registry '${url}'`,
          }),
        ),
      ];
    case "apt": {
      const ubuntu = r.upstream.includes("ubuntu"),
        distro = ubuntu ? "ubuntu" : "debian";
      const suite =
        (ubuntu ? "noble" : "bookworm") + (r.details.is_security_source ? "-security" : "");
      const choices = [
        basic(
          "deb822",
          t(
            "Save under /etc/apt/sources.list.d/ on the client. Confirm the suite and installed archive keyring. Keep signature checks enabled.",
            "保存在客户端的 /etc/apt/sources.list.d/ 下。确认发行套件和本机密钥环，保留签名验证。",
          ),
          [
            { key: "suite", label: t("Suite", "发行套件"), initial: suite },
            {
              key: "components",
              label: t("Components", "组件"),
              initial: "main",
              valid: /^[\w-]+( [\w-]+)*$/,
            },
            {
              key: "keyring",
              label: t("Client keyring", "客户端密钥环"),
              initial: `/usr/share/keyrings/${distro}-archive-keyring.gpg`,
              valid: /^\/[\w./-]+$/,
            },
          ],
          (v) => ({
            code: `Types: deb\nURIs: ${url}\nSuites: ${v.suite}\nComponents: ${v.components}\nSigned-By: ${v.keyring}`,
            verify: "sudo apt-get update --error-on=any",
          }),
          id + ".sources",
        ),
      ];
      if (data.apt_forward_addr) {
        const port = data.apt_forward_addr.split(":").at(-1);
        choices.push(
          basic(
            t("Forward proxy", "正向代理"),
            t(
              "Save this file under /etc/apt/apt.conf.d/ and keep your existing sources. Use a reachable proxy address. HTTPS uses a CONNECT tunnel and bypasses the cache.",
              "将此文件保存到 /etc/apt/apt.conf.d/，保留原软件源，填写客户端可达的代理地址。HTTPS 使用 CONNECT 隧道，不缓存。",
            ) +
              (data.apt_proxy_auth
                ? t(" Proxy credentials are required.", " 需要配置代理认证。")
                : ""),
            [
              {
                key: "host",
                label: t("Proxy host and port", "代理主机与端口"),
                initial: new URL(data.public_base_url).hostname + ":" + port,
                valid: /^(?:[a-z0-9.-]+|\[[a-f0-9:]+\]):\d{1,5}$/i,
              },
            ],
            (v) =>
              Number(v.host.split(":").at(-1)) > 0 && Number(v.host.split(":").at(-1)) <= 65535
                ? {
                    url: `http://${v.host}/`,
                    code: `Acquire::http::Proxy "http://${v.host}/";\nAcquire::https::Proxy "http://${v.host}/";`,
                    verify: "sudo apt-get update --error-on=any",
                  }
                : null,
            "01omni-proxy",
          ),
        );
      }
      return choices;
    }
    case "github": {
      const choices = [
        basic(
          "Git / LFS · Raw · API · Releases",
          t(
            "Paste a repository, archive, release asset, raw file or API URL. Use Git LFS for LFS files. Keep private credentials in your client. Authenticated requests bypass shared storage.",
            "粘贴仓库、源码归档、发行附件、原始文件或 API 地址。LFS 文件需安装 Git LFS。请在客户端配置私有凭证，带认证的请求仅转发。",
          ),
          [
            {
              key: "url",
              label: t("Public GitHub URL", "GitHub 公开地址"),
              initial: "",
              placeholder: "https://github.com/owner/repo",
              valid: /^https:\/\/.+/,
            },
          ],
          (v) => github(v.url, r),
        ),
      ];
      const hosts = r.details.allowed_shortcut_hosts;
      if (
        r.details.allow_archive_prefix === true &&
        Array.isArray(hosts) &&
        hosts.some((h) => typeof h === "string" && h.toLowerCase() === "github.com")
      ) {
        choices.push(
          basic(
            t("Archive prefix", "归档前缀"),
            t(
              "Use this prefix when a build appends a full GitHub archive URL. Keep the trailing slash and configure any reverse proxy to preserve both slashes in https://.",
              "适用于在前缀后拼接完整 GitHub 归档地址的构建工具。保留前缀末尾的斜线，并确保反向代理保留 https:// 中的双斜线。",
            ),
            [],
            () => ({
              url: url + "prefix/",
              code: `export ASCEND_GITHUB_MIRROR_URLS='${url}prefix/'`,
              verify: check(
                `${url}prefix/https://github.com/octocat/Hello-World/archive/refs/heads/master.tar.gz`,
              ),
            }),
          ),
        );
      }
      return choices;
    }
    case "go_proxy":
      return [
        basic(
          "GOPROXY",
          t(
            "Set the module proxy for this shell. Keep checksum verification enabled.",
            "设置当前终端的模块代理，保留校验和验证。",
          ),
          [path("golang.org/x/sys")],
          (v) => ({ code: `export GOPROXY='${url}'`, verify: `go list -m -versions '${v.path}'` }),
        ),
      ];
    case "apk":
      return [
        basic(
          "/etc/apk/repositories",
          t(
            "Match the Alpine release on this machine. Keep the distribution signing keys.",
            "选择与本机一致的 Alpine 版本，保留发行版签名密钥。",
          ),
          [version("v3.21")],
          (v) => ({
            code: `${url}/${v.version}/main\n${url}/${v.version}/community`,
            verify: "apk update",
          }),
          "repositories",
        ),
      ];
    case "rpm":
      return [
        basic(
          "/etc/yum.repos.d/",
          t(
            "Set the repository path and retain your trusted RPM keys.",
            "设置仓库相对路径，保留受信任的 RPM 密钥。",
          ),
          [path("elrepo/el9/x86_64")],
          (v) => ({
            code: `[${id}]\nname=${id}\nbaseurl=${url}/${v.path}/\nenabled=1\ngpgcheck=1`,
            verify: `dnf --repo='${id}' makecache`,
          }),
          id + ".repo",
        ),
      ];
    case "pacman":
      return [
        basic(
          "/etc/pacman.d/mirrorlist",
          t(
            "Place this mirror first. Leave SigLevel intact.",
            "将此镜像放在首位，保留 SigLevel 设置。",
          ),
          [],
          () => ({
            code: `Server = ${url}/$repo/os/$arch`,
            verify: check(url + "/core/os/x86_64/core.db"),
          }),
          "mirrorlist",
        ),
      ];
    case "git":
      return [
        basic(
          "git clone",
          t(
            "Enter the read-only repository path relative to the mirror. Push is disabled.",
            "填写相对于镜像的只读仓库路径，不支持推送。",
          ),
          [{ ...path(params.get("repo") ?? ""), placeholder: "owner/repo.git" }],
          (v) => ({
            url: url + v.path,
            code: `git clone --depth=1 '${url}${v.path}'`,
            verify: `git ls-remote '${url}${v.path}' HEAD`,
          }),
        ),
      ];
    case "releases":
      return [
        basic(
          "curl",
          t(
            "Choose a file relative to the release mirror. Check the upstream checksum before use.",
            "选择相对于发行镜像的文件，使用前请核对上游校验和。",
          ),
          [
            path(
              r.details.manifest_mode === "sidecar_sha256"
                ? "dist/channel-rust-stable.toml"
                : "v22.14.0/SHASUMS256.txt",
            ),
          ],
          (v) => ({ code: `curl -fsSLO '${url}/${v.path}'`, verify: check(url + "/" + v.path) }),
        ),
      ];
    case "conda":
      return [
        basic(
          "~/.condarc",
          t("Merge the channel into your Conda configuration.", "将频道合并到 Conda 配置。"),
          [path("pkgs/main")],
          (v) => ({
            code: `channels:\n  - ${url}/${v.path}`,
            verify: `conda search --override-channels -c '${url}/${v.path}' python`,
          }),
          ".condarc",
        ),
      ];
    case "maven":
      return [
        basic(
          "Maven",
          t(
            "Insert this mirror under mirrors in ~/.m2/settings.xml. Confirm the upstream repository ID.",
            "在 ~/.m2/settings.xml 的 mirrors 下插入此镜像，请核对上游仓库 ID。",
          ),
          [{ key: "repo", label: t("Mirror of", "上游仓库 ID"), initial: r.id }],
          (v) => ({
            code: `<mirror>\n  <id>${id}</id>\n  <url>${url}</url>\n  <mirrorOf>${v.repo}</mirrorOf>\n</mirror>`,
            verify: "mvn dependency:resolve",
          }),
        ),
        basic(
          "Gradle",
          t("Add the repository to build.gradle.kts.", "将仓库加入 build.gradle.kts。"),
          [],
          () => ({
            code: `repositories {\n  maven { url = uri("${url}") }\n}`,
            verify: "./gradlew dependencies",
          }),
        ),
      ];
    case "oci":
      return [
        basic(
          "Docker",
          t(
            "Use a repository on this registry. Docker requires a trusted TLS endpoint by default.",
            "选择此注册表中的仓库。Docker 默认要求受信任的 TLS 端点。",
          ),
          [
            path(r.upstream.includes("ghcr.io") ? "homebrew/core/jq" : "library/alpine"),
            {
              key: "tag",
              label: t("Image tag", "镜像标签"),
              initial: r.upstream.includes("ghcr.io") ? "1.7.1" : "latest",
            },
          ],
          (v) => ({
            code: `docker pull '${url}/${v.path}:${v.tag}'`,
            verify: `docker manifest inspect '${url}/${v.path}:${v.tag}'`,
          }),
        ),
      ];
    case "rubygems":
      return [
        basic(
          "Bundler",
          t("Configure the mirror for this project only.", "只在当前项目中配置镜像。"),
          [verificationPackage("rack")],
          (v) => ({
            code: `bundle config set --local mirror.https://rubygems.org '${url}'`,
            verify: `gem fetch --clear-sources --source '${url}' '${v.pkg}'`,
          }),
        ),
      ];
    case "nix":
      return [
        basic(
          "nix.conf",
          t(
            "Check the signing keys before trusting a substituter. Keep signature verification enabled.",
            "信任替代源前先核对签名公钥，保留签名校验。",
          ),
          [],
          () => ({
            code:
              `extra-substituters = ${url}` +
              (Array.isArray(r.details.trusted_public_keys) && r.details.trusted_public_keys.length
                ? "\nextra-trusted-public-keys = " + r.details.trusted_public_keys.join(" ")
                : ""),
            verify: check(url + "/nix-cache-info"),
          }),
        ),
      ];
    case "pub":
      return [
        basic(
          cli,
          t("Run this from a Dart or Flutter project.", "在 Dart 或 Flutter 项目中执行。"),
          [],
          () => ({ code: `export PUB_HOSTED_URL='${url}'`, verify: "dart pub get -v" }),
        ),
      ];
    case "cran":
      return [
        basic(
          ".Rprofile",
          t(
            "Set the repository for R and check package availability.",
            "设置 R 仓库并查询包信息。",
          ),
          [verificationPackage("ggplot2")],
          (v) => ({
            code: `options(repos = c(CRAN = "${url}"))`,
            verify: `available.packages()["${v.pkg}", "Version"]`,
          }),
        ),
      ];
    case "nuget":
      return [
        basic(
          "dotnet",
          t(
            "Register this service index, then restore from your project directory.",
            "注册服务索引，在项目目录中还原依赖。",
          ),
          [],
          () => ({
            code: `dotnet nuget add source '${url}' --name '${id}'`,
            verify: `dotnet restore --source '${url}'`,
          }),
        ),
      ];
    case "helm":
      return [
        basic(
          "Helm",
          t(
            "Register this repository, then search its chart index.",
            "注册此仓库并查询 Chart 索引。",
          ),
          [verificationPackage("cert-manager")],
          (v) => ({
            code: `helm repo add '${id}' '${url}'`,
            verify: `helm search repo '${id}/${v.pkg}'`,
          }),
        ),
      ];
  }
}
