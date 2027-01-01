import { useState, useEffect } from "react";
import { ArrowRight, ChevronLeft, ChevronRight, Search, Archive } from "lucide-react";
import { type Client, message } from "../client";
import { useText, relative, timestamp, resourceType } from "../i18n";
import {
  bytes,
  ecosystemName,
  configuredEcosystems,
  type Page,
  type Summary,
  type Item,
} from "../model";
import { Details } from "./Details";
import { Mark } from "../common";
import { identity } from "./identity";

function Capacity({ data }: { data: Summary }) {
  const t = useText(),
    c = data.cache,
    a = c.accounting;
  const parts = [
    [t("Published", "已发布"), a.published_bytes],
    [t("Reserved", "已预留"), a.reserved_bytes],
    [t("Retiring", "待回收"), a.retiring_bytes],
    [t("Quarantined", "已隔离"), a.quarantined_bytes],
  ] as const;
  const used = parts.reduce((sum, [, v]) => sum + v, 0);
  return (
    <section className="capacity" aria-label={t("Shared capacity", "共享容量")}>
      <div className="spread">
        <h2>{t("Shared storage", "共享存储")}</h2>
        <span>
          <b>{c.degraded ? t("Unknown", "未知") : bytes(used)}</b> / {bytes(c.total_capacity_bytes)}
        </span>
      </div>
      <div className="meter">
        {!c.degraded &&
          parts.map(([k, v], i) => (
            <span
              key={k}
              className={"s" + i}
              style={{ width: (v / c.total_capacity_bytes) * 100 + "%" }}
            />
          ))}
      </div>
      <div className="row legend">
        {parts.map(([name, n], i) => (
          <span key={name}>
            <i className={"s" + i} />
            {name} <b>{c.degraded ? "—" : bytes(n)}</b>
          </span>
        ))}
        <a href="#operations">
          {c.readable_shards}/{c.shard_count} {t("shards readable", "分片可读")}
          <ArrowRight />
        </a>
      </div>
    </section>
  );
}

type Props = { data: Summary; client: Client; eco: string; id: string; tick: number };
const keyOf = (item: Item) => item.shard + "." + item.generation;
export function Explorer({ data, client, eco, id, tick }: Props) {
  const t = useText();
  const [query, setQuery] = useState(""),
    [group, setGroup] = useState(eco),
    [route, setRoute] = useState(id);
  const [history, setHistory] = useState<string[]>([]);
  const [response, setResponse] = useState<{ key: string; page?: Page; error?: unknown }>();
  const [retry, setRetry] = useState(0);
  const [selection, select] = useState<string | null>(() =>
    window.matchMedia("(min-width: 960px)").matches ? null : "",
  );
  const cursor = history.at(-1);
  const requestKey = JSON.stringify([query, group, route, cursor, tick, retry]);
  const { page, error } = response?.key === requestKey ? response : {};
  useEffect(() => {
    const ac = new AbortController();
    const params = new URLSearchParams({ ecosystem: group, route, q: query.trim() });
    if (cursor) params.set("cursor", cursor);

    const timer = setTimeout(
      () => {
        void client.inventory(params, ac.signal).then(
          (p) => {
            if (!ac.signal.aborted) setResponse({ key: requestKey, page: p });
          },
          (e) => {
            if (!ac.signal.aborted) setResponse({ key: requestKey, error: e });
          },
        );
      },
      query ? 220 : 0,
    );
    return () => {
      clearTimeout(timer);
      ac.abort();
    };
  }, [client, query, group, route, cursor, requestKey]);
  const chosen =
    page?.items.find((row) => keyOf(row) === selection) ??
    (selection === "" ? undefined : page?.items[0]);
  const filtered = Boolean(query.trim() || group || route);
  const groups = configuredEcosystems(data.routes);
  const routes = new Set(
    data.routes.filter((r) => !group || r.ecosystem === group).map((r) => r.id),
  );
  // Keep an old selection visible if a route was removed after objects were published.
  if (route) routes.add(route);
  const paginated = history.length > 0 || !!page?.next;
  function reset() {
    setQuery("");
    setGroup("");
    setRoute("");
    setHistory([]);
  }
  function pick(item: Item) {
    select(keyOf(item));
    if (window.matchMedia("(max-width: 959px)").matches)
      requestAnimationFrame(() =>
        document.querySelector(".inspector")?.scrollIntoView({ block: "start" }),
      );
  }
  return (
    <>
      <Capacity data={data} />
      <div className={"workspace" + (chosen ? " selected" : "")}>
        <section className="inventory">
          <div className="filters row">
            <div className="search">
              <Search />
              <input
                aria-label={t("Search cache", "搜索缓存")}
                type="search"
                placeholder={t("Search packages, versions, paths…", "搜索包、版本或路径…")}
                maxLength={128}
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setHistory([]);
                }}
              />
            </div>
            <select
              aria-label={t("Ecosystem", "生态")}
              value={group}
              onChange={(e) => {
                setGroup(e.target.value);
                setRoute("");
                setHistory([]);
              }}
            >
              <option value="">{t("All ecosystems", "全部生态")}</option>
              {group && !groups.some((e) => e === group) && (
                <option value={group}>{ecosystemName(group)}</option>
              )}
              {groups.map((e) => (
                <option key={e} value={e}>
                  {ecosystemName(e)}
                </option>
              ))}
            </select>
            <select
              aria-label={t("Route", "路由")}
              value={route}
              onChange={(e) => {
                setRoute(e.target.value);
                setHistory([]);
              }}
            >
              <option value="">{t("All routes", "全部路由")}</option>
              {[...routes].map((v) => (
                <option key={v}>{v}</option>
              ))}
            </select>
          </div>
          {page?.unreadable_shards && page.items.length > 0 ? (
            <p role="alert" className="notice">
              {t("Partial results. Unreadable shards", "部分结果，不可读分片数")}{" "}
              {page.unreadable_shards}
            </p>
          ) : null}
          {error !== undefined ? (
            <div className="empty" role="alert">
              {message(error, t)}
              <button onClick={() => setRetry((n) => n + 1)}>{t("Retry", "重试")}</button>
            </div>
          ) : !page ? (
            <p className="empty" role="status">
              {t("Loading objects…", "正在加载对象…")}
            </p>
          ) : page.items.length === 0 ? (
            <div className="empty">
              <Archive />
              <h3>
                {page.unreadable_shards
                  ? t("Incomplete search. Unreadable shards", "结果不完整，不可读分片数") +
                    " " +
                    page.unreadable_shards
                  : filtered
                    ? t("No matches", "未找到匹配项")
                    : t("No live objects", "暂无有效对象")}
              </h3>
              {filtered ? (
                <button onClick={reset}>{t("Clear filters", "清除筛选")}</button>
              ) : (
                !page.unreadable_shards &&
                data.routes.length > 0 && (
                  <a href="#setup">
                    {t("Set up a client", "配置客户端")}
                    <ArrowRight />
                  </a>
                )
              )}
            </div>
          ) : (
            <div className="objects">
              <div className="object headings">
                <span>{t("Package or file", "包或文件")}</span>
                <span>{t("Version", "版本")}</span>
                <span>{t("Size", "大小")}</span>
                <span>{t("Published", "发布时间")}</span>
                <span />
              </div>
              {page.items.map((item) => {
                const [name, version] = identity(item),
                  label = item.label,
                  key = keyOf(item);
                return (
                  <button
                    key={key}
                    className="object"
                    aria-pressed={chosen === item}
                    onClick={() => pick(item)}
                  >
                    <span className="row">
                      <Mark eco={label?.ecosystem ?? "?"} />
                      <span className="object-name">
                        <strong title={label?.resource}>
                          {name ||
                            (label
                              ? resourceType(label.surface, t)
                              : t("Unlabeled object", "无标签对象"))}
                        </strong>
                        <small>
                          {label
                            ? (name ? resourceType(label.surface, t) + " · " : "") +
                              ecosystemName(label.ecosystem) +
                              " / " +
                              label.route_id
                            : t("Legacy entry", "旧条目")}
                        </small>
                      </span>
                    </span>
                    <span title={version}>{version || "—"}</span>
                    <span>{bytes(item.size)}</span>
                    <span title={timestamp(item.published_at, t)}>
                      {relative(item.published_at, page.sampled_at_secs, t)}
                    </span>
                    <ChevronRight />
                  </button>
                );
              })}
            </div>
          )}
          {(paginated || (page && page.items.length > 0 && filtered)) && (
            <footer className="spread">
              {filtered && !!page?.items.length && (
                <button className="text" onClick={reset}>
                  {t("Clear filters", "清除筛选")}
                </button>
              )}
              {paginated && (
                <div className="row">
                  <button
                    className="icon"
                    aria-label={t("Previous page", "上一页")}
                    disabled={!history.length}
                    onClick={() => setHistory((h) => h.slice(0, -1))}
                  >
                    <ChevronLeft />
                  </button>
                  <span>
                    {t("Page", "页码")} {history.length + 1}
                  </span>
                  <button
                    className="icon"
                    aria-label={t("Next page", "下一页")}
                    disabled={!page?.next}
                    onClick={() => {
                      const next = page?.next;
                      if (next) setHistory((h) => [...h, next]);
                    }}
                  >
                    <ChevronRight />
                  </button>
                </div>
              )}
            </footer>
          )}
        </section>
        {chosen && (
          <Details
            key={keyOf(chosen)}
            item={chosen}
            data={data}
            client={client}
            close={() => {
              select("");
              if (innerWidth < 960) document.querySelector(".inventory")?.scrollIntoView();
            }}
          />
        )}
      </div>
    </>
  );
}
