import { useState } from "react";
import { ArrowRight, Search, ShieldCheck, RotateCw } from "lucide-react";
import { useText } from "../i18n";
import {
  clients,
  duration,
  ecosystems,
  routeKey,
  type Summary,
  type Ecosystem,
  type Route,
} from "../model";
import { Code, Fact, Mark } from "../common";
import { recipes, validFields } from "./recipes";

function Wizard({ data, r, query }: { data: Summary; r: Route; query: string }) {
  const t = useText(),
    options = recipes(r, data, t, query);
  const [index, setIndex] = useState(0),
    [values, edit] = useState<Record<string, string>>({});
  const option = options[index];
  const input = Object.fromEntries(option.fields.map((f) => [f.key, values[f.key] ?? f.initial]));
  const safe = /^[a-zA-Z0-9:/@+._~%[\]-]+$/.test(r.endpoint);
  const output = safe && validFields(option.fields, input) ? option.generate(input) : null;
  return (
    <div className="steps">
      <div className="spread">
        <h2>{t("2. Customize", "2. 调整配置")}</h2>
        {options.length === 1 && <span className="muted">{option.name}</span>}
      </div>
      {options.length > 1 && (
        <div className="row switch">
          {options.map((o, i) => (
            <button
              key={o.name}
              aria-pressed={index === i}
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
      {data.data_plane_auth_mode === "mtls" && (
        <p className="notice">
          <ShieldCheck />
          {t(
            "mTLS required. Install the client certificate, private key and CA in your tool before testing.",
            "需要双向 TLS，测试前请在工具中配置客户端证书、私钥和 CA。",
          )}
        </p>
      )}
      <div className="fields">
        {option.fields.map((f) => (
          <label key={f.key}>
            {f.label}
            <input
              autoComplete="off"
              spellCheck="false"
              maxLength={512}
              value={input[f.key]}
              onChange={(e) => edit({ ...values, [f.key]: e.target.value })}
            />
          </label>
        ))}
      </div>
      {!output ? (
        <p role="alert" className="error">
          {!safe
            ? t("Check the proxy endpoint with your administrator.", "请联系管理员检查代理地址。")
            : r.ecosystem === "github"
              ? t(
                  "Use a public HTTPS GitHub URL without credentials, query or fragment.",
                  "请使用不含凭证、查询参数或片段的 GitHub 公开 HTTPS 地址。",
                )
              : t(
                  "Check required values and remove unsupported characters.",
                  "请填写必填项并移除不支持的字符。",
                )}
        </p>
      ) : (
        <>
          <Code
            title={option.file ?? t("Live preview", "实时预览")}
            file={option.file}
            code={output.code}
          />
          {output.shortcut && (
            <Code title={t("Allowed shortcut", "允许的快捷地址")} code={output.shortcut} />
          )}
          <h2>{t("3. Verify the connection", "3. 验证连接")}</h2>
          <p>
            {t(
              "Run this on your client. Reload the cache after requesting a public package. Some requests only forward or revalidate.",
              "在客户端执行以下命令。请求公开包后重新加载缓存，部分请求仅转发或需要再验证。",
            )}
          </p>
          <Code code={output.verify} title={t("Verification", "验证命令")} />
          <a className="text" href={"#cache/" + r.ecosystem + "/" + r.id}>
            {t("Browse this route", "浏览此路由的缓存")}
            <ArrowRight />
          </a>
        </>
      )}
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
  const selected = ecosystems.find((e) => e === eco) ?? data.routes[0]?.ecosystem ?? "crates_io";
  const routes = data.routes.filter((r) => r.ecosystem === selected);
  const route = routes.find((r) => r.id === id) ?? routes[0];
  const matches = ecosystems.filter((e) =>
    [e, ...clients[e].slice(0, 2)].join(" ").toLowerCase().includes(search.toLowerCase().trim()),
  );
  function link(e: Ecosystem) {
    return "#setup/" + e;
  }
  return (
    <>
      <div className="title">
        <h1>{t("Client setup", "客户端配置")}</h1>
        <p>
          {t(
            "Build and verify a local configuration. No changes are made to the proxy.",
            "生成并验证客户端本地配置，不会修改代理服务。",
          )}
        </p>
      </div>
      <div className="setup">
        <section className="chooser">
          <h2>{t("Choose a client", "选择客户端")}</h2>
          <div className="search">
            <Search />
            <input
              type="search"
              aria-label={t("Find client", "搜索客户端")}
              value={search}
              placeholder={t("Search 20 clients", "搜索 20 种客户端")}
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
            {ecosystems.map((e) => (
              <option key={e} value={e}>
                {clients[e][0]}
              </option>
            ))}
          </select>
        </section>
        <section className="recipe">
          <div className="spread">
            <h2>{t("1. Select a route", "1. 选择路由")}</h2>
            <strong>{clients[selected][1]}</strong>
          </div>
          {route ? (
            <>
              <select
                aria-label={t("Route", "路由")}
                value={route.id}
                onChange={(e) => {
                  location.hash = link(selected) + "/" + e.target.value;
                }}
              >
                {routes.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.id} · {r.endpoint}
                  </option>
                ))}
              </select>
              <RouteInfo r={route} data={data} />
              <Wizard
                key={routeKey(route) + query}
                r={route}
                data={data}
                query={route.id === id ? query : ""}
              />
            </>
          ) : (
            <p className="notice">
              {t(
                "No route configured. Ask your operator to enable this ecosystem, then reload.",
                "此生态尚未配置路由，请联系运维人员启用后重新加载。",
              )}
            </p>
          )}
        </section>
      </div>
    </>
  );
}
