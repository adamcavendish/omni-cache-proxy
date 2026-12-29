import { useEffect, useState } from "react";
import { X, Terminal, RotateCw } from "lucide-react";
import { type Client, message } from "../client";
import { useText, timestamp, resourceType } from "../i18n";
import { bytes, ecosystemName, type Item, type Summary } from "../model";
import { Fact, Mark } from "../common";
import { setupLink } from "../setup/package";
import { identity } from "./identity";

export function Details({
  item,
  data,
  client,
  close,
}: {
  item: Item;
  data: Summary;
  client: Client;
  close: () => void;
}) {
  const t = useText(),
    [name, version] = identity(item),
    l = item.label;
  const [versions, setVersions] = useState<string[]>(),
    [error, setError] = useState<unknown>();
  const route = data.routes.find((r) => r.ecosystem === l?.ecosystem && r.id === l?.route_id);
  useEffect(() => {
    if (!item.versions_available) return;
    const ac = new AbortController();
    void client.versions(item.shard, item.generation, ac.signal).then(
      (v) => {
        if (!ac.signal.aborted) setVersions(v);
      },
      (e) => {
        if (!ac.signal.aborted) setError(e);
      },
    );
    return () => ac.abort();
  }, [client, item]);
  return (
    <aside className="inspector" aria-label={t("Object details", "对象详情")}>
      <div className="inspect-body">
        <div className="spread">
          <h2>{t("Object details", "对象详情")}</h2>
          <button className="icon" aria-label={t("Close details", "关闭详情")} onClick={close}>
            <X />
          </button>
        </div>
        <div className="identity row">
          <Mark eco={l?.ecosystem ?? "?"} />
          <div>
            <h3>
              {name || (l ? resourceType(l.surface, t) : t("Unlabeled object", "无标签对象"))}
            </h3>
            <span>
              {l && ecosystemName(l.ecosystem)}
              {version && " · " + version}
            </span>
          </div>
        </div>
        <p className="path">
          {l?.resource ||
            t("No public name is recorded for this object.", "此对象未记录可公开显示的名称。")}
        </p>
        <dl>
          <Fact label={t("Route", "路由")} value={l?.route_id ?? "—"} />
          <Fact
            label={t("Resource type", "资源类型")}
            value={l ? <span title={l.surface}>{resourceType(l.surface, t)}</span> : "—"}
          />
          <Fact label={t("Body size", "正文大小")} value={bytes(item.size)} />
          <Fact
            label={t("Shard / generation", "分片 / 代次")}
            value={item.shard + " / " + item.generation}
          />
        </dl>
        <dl>
          <Fact label={t("Published", "发布时间")} value={timestamp(item.published_at, t)} />
          <Fact label={t("Validated", "验证时间")} value={timestamp(item.revalidated_at, t)} />
          <Fact label={t("Expires", "过期时间")} value={timestamp(item.expires_at, t)} />
        </dl>
        {item.versions_available && (
          <section className="versions">
            <h3>{t("Versions in this index", "索引中的版本")}</h3>
            <p>
              {t(
                "Up to 500 listed versions. The archives may not be cached.",
                "最多显示 500 个索引版本，归档文件可能尚未缓存。",
              )}
            </p>
            {route && name && !!versions?.length && (
              <p>
                {t("Choose a version to configure your client.", "选择版本即可生成客户端配置。")}
              </p>
            )}
            {error !== undefined ? (
              <p role="alert">{message(error, t)}</p>
            ) : !versions ? (
              t("Loading…", "加载中…")
            ) : !versions.length ? (
              t("No readable version list in this format.", "当前格式中没有可读取的版本列表。")
            ) : (
              <div>
                {versions
                  .toSorted((a, b) => b.localeCompare(a, "en", { numeric: true }))
                  .map((v) =>
                    route && name ? (
                      <a
                        key={v}
                        href={setupLink(route, name, v)}
                        title={t("Set up this version", "配置此版本")}
                      >
                        <code>{v}</code>
                      </a>
                    ) : (
                      <code key={v}>{v}</code>
                    ),
                  )}
              </div>
            )}
          </section>
        )}
        {route && (
          <div className="actions">
            <a className="button" href={setupLink(route, name, version)}>
              <Terminal />
              {t("Configure client", "配置客户端")}
            </a>
            {route.can_refresh && (
              <a className="button" href={"#operations/" + route.ecosystem + "/" + route.id}>
                <RotateCw />
                {t("Refresh route", "刷新路由")}
              </a>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
