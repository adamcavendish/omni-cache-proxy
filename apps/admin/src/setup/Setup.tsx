import { useState } from "react";
import { ArrowRight, Search, ShieldCheck, RotateCw } from "lucide-react";
import { useText } from "../i18n";
import {
  clients,
  duration,
  configuredEcosystems,
  routeKey,
  type Summary,
  type Ecosystem,
  type Route,
} from "../model";
import { Code, Fact, Mark } from "../common";
import { recipes, validFields } from "./recipes";

function validEndpoint(r: Route) {
  return /^[a-zA-Z0-9:/+._~%[\]-]+$/.test(r.endpoint);
}

function pipNeedsHttps(r: Route) {
  if (r.ecosystem !== "pypi") return false;
  const index = URL.parse(r.endpoint);
  return (
    index?.protocol === "http:" && !/^(localhost|127(?:\.\d+){3}|\[::1\])$/.test(index.hostname)
  );
}

function Instructions({ data, r, query }: { data: Summary; r: Route; query: string }) {
  const t = useText(),
    options = recipes(r, data, t, query);
  const [index, setIndex] = useState(0),
    [values, edit] = useState<Record<string, string>>({});
  const option = options[index] ?? options[0];
  const input = Object.fromEntries(option.fields.map((f) => [f.key, values[f.key] ?? f.initial]));
  const output = validFields(option.fields, input) ? option.generate(input) : null;
  return (
    <div className="steps">
      {options.length === 1 && <h3>{option.name}</h3>}
      {options.length > 1 && (
        <div className="row switch">
          {options.map((o, i) => (
            <button
              key={o.name}
              aria-pressed={option === o}
              onClick={() => {
                edit({});
                setIndex(i);
              }}
            >
              {o.name}
            </button>
          ))}
        </div>
      )}
      <p>{option.note}</p>
      {pipNeedsHttps(r) && (
        <p className="notice">
          {t(
            "pip ignores this HTTP index by default. Ask your administrator for an HTTPS endpoint before using it.",
            "pip 默认会忽略这个 HTTP 索引。请联系管理员提供 HTTPS 地址后再使用。",
          )}
        </p>
      )}
      {data.data_plane_auth_mode === "mtls" && (
        <p className="notice">
          <ShieldCheck />
          {t(
            "mTLS required. Install the client certificate, private key and CA in your tool before testing.",
            "需要双向 TLS，测试前请在工具中配置客户端证书、私钥和 CA。",
          )}
        </p>
      )}
      {option.fields.length > 0 && (
        <div className="fields">
          {option.fields.map((f) => (
            <label key={f.key}>
              {f.label}
              <input
                autoComplete="off"
                spellCheck="false"
                maxLength={512}
                placeholder={f.placeholder}
                value={input[f.key]}
                onChange={(e) => edit({ ...values, [f.key]: e.target.value })}
              />
            </label>
          ))}
        </div>
      )}
      {!output ? (
        option.fields.every((f) => input[f.key]) && (
          <p role="alert" className="error">
            {r.ecosystem === "github"
              ? t(
                  "Use a public HTTPS GitHub URL without credentials, query or fragment.",
                  "请使用不含凭证、查询参数或片段的 GitHub 公开 HTTPS 地址。",
                )
              : t(
                  "Check required values and remove unsupported characters.",
                  "请填写必填项并移除不支持的字符。",
                )}
          </p>
        )
      ) : (
        <>
          {output.url && <Code address title={t("Client URL", "客户端 URL")} code={output.url} />}
          <Code title={option.file ?? t("Command", "命令")} file={option.file} code={output.code} />
          {output.shortcut && (
            <Code title={t("Allowed shortcut", "允许的快捷地址")} code={output.shortcut} />
          )}
          <Code code={output.verify} title={t("Verification", "验证命令")} />
        </>
      )}
      <a className="text" href={"#cache/" + r.ecosystem + "/" + r.id}>
        {t("Browse this route", "浏览此路由的缓存")}
        <ArrowRight />
      </a>
    </div>
  );
}

function RouteInfo({ r, data }: { r: Route; data: Summary }) {
  const t = useText();
  return (
    <details className="policy">
      <summary>{t("Route policy and counters", "路由策略与计数")}</summary>
      <dl>
        <Fact label={t("Upstream", "上游")} value={r.upstream} />
        <Fact label={t("Reuse window", "复用窗口")} value={duration(r.revalidate_after_secs)} />
        <Fact
          label={t("Metadata TTL", "元数据 TTL")}
          value={duration(r.metadata_retention_ttl_secs)}
        />
        {r.artifact_retention_ttl_secs !== null && (
          <Fact
            label={t("Artifact TTL", "制品 TTL")}
            value={duration(r.artifact_retention_ttl_secs)}
          />
        )}
        {Object.entries(r.details).map(([k, v]) => (
          <Fact
            key={k}
            label={k}
            value={
              Array.isArray(v)
                ? v.join(", ") || "—"
                : typeof v === "boolean"
                  ? v
                    ? t("Yes", "是")
                    : t("No", "否")
                  : (v ?? "—")
            }
          />
        ))}
      </dl>
      <h3>{t("Ecosystem counters on this replica", "当前副本的生态计数")}</h3>
      <dl>
        {data.surfaces
          .filter(([e]) => e === r.ecosystem)
          .map(([, surface, n]) => (
            <Fact key={surface} label={surface} value={n} />
          ))}
      </dl>
      {r.can_refresh && (
        <a className="text" href={"#operations/" + r.ecosystem + "/" + r.id}>
          <RotateCw />
          {t("Refresh resources", "刷新资源")}
        </a>
      )}
    </details>
  );
}

export function Setup({
  data,
  eco,
  id,
  query,
}: {
  data: Summary;
  eco: string;
  id: string;
  query: string;
}) {
  const t = useText();
  const [search, setSearch] = useState("");
  const available = configuredEcosystems(data.routes);
  const selected = available.find((e) => e === eco) ?? available[0];
  const routes = data.routes.filter((r) => r.ecosystem === selected);
  const route = id ? routes.find((r) => r.id === id) : routes[0];
  const matches = available.filter((e) =>
    [e, ...clients[e].slice(0, 2)].join(" ").toLowerCase().includes(search.toLowerCase().trim()),
  );
  function link(e: Ecosystem) {
    return "#setup/" + e;
  }
  if (!selected || (eco && eco !== selected)) {
    return (
      <>
        <p className="notice">
          {selected
            ? t("This client is not configured.", "此客户端尚未配置。")
            : t("No client routes are configured.", "此实例尚未配置客户端路由。")}
        </p>
        {selected && <a href="#setup">{t("Show configured clients", "查看已配置的客户端")}</a>}
      </>
    );
  }
  return (
    <div className="setup">
      <section className="chooser">
        <div className="search">
          <Search />
          <input
            type="search"
            aria-label={t("Find client", "搜索客户端")}
            value={search}
            placeholder={t("Search configured clients", "搜索已配置的客户端")}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <div className="list">
          {matches.map((e) => (
            <a key={e} href={link(e)} aria-current={e === selected ? "page" : undefined}>
              <Mark eco={e} />
              {clients[e][0]}
              <small>{data.routes.filter((r) => r.ecosystem === e).length}</small>
            </a>
          ))}
          {!matches.length && <p>{t("No clients found.", "未找到客户端。")}</p>}
        </div>
        <select
          className="mobile"
          aria-label={t("Client", "客户端")}
          value={selected}
          onChange={(e) => {
            location.hash = "#setup/" + e.target.value;
          }}
        >
          {available.map((e) => (
            <option key={e} value={e}>
              {clients[e][0]}
            </option>
          ))}
        </select>
      </section>
      <section className="recipe">
        <div className="route-heading">
          <h2>{clients[selected][1]}</h2>
          {route && routes.length === 1 ? (
            <code>{route.id}</code>
          ) : (
            <select
              aria-label={t("Route", "路由")}
              value={route?.id ?? ""}
              onChange={(e) => {
                location.hash = link(selected) + "/" + e.target.value;
              }}
            >
              {!route && (
                <option value="" disabled>
                  {t("Select a route", "选择路由")}
                </option>
              )}
              {routes.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.id}
                </option>
              ))}
            </select>
          )}
        </div>
        {!route ? (
          <p className="notice">
            {t(
              "This route is unavailable. Select a configured route.",
              "此路由不可用，请选择已配置的路由。",
            )}
          </p>
        ) : !validEndpoint(route) ? (
          <p role="alert" className="error">
            {t("Check the proxy endpoint with your administrator.", "请联系管理员检查代理地址。")}
          </p>
        ) : (
          <>
            <Code
              address
              title={
                selected === "oci"
                  ? t("Registry prefix", "镜像仓库前缀")
                  : t("Route URL", "路由 URL")
              }
              code={route.endpoint}
            />
            <RouteInfo r={route} data={data} />
            <Instructions
              key={routeKey(route) + query}
              r={route}
              data={data}
              query={route.id === id ? query : ""}
            />
          </>
        )}
      </section>
    </div>
  );
}
