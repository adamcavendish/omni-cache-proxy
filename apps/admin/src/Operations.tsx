import { useState } from "react";
import { RefreshCw, Trash2 } from "lucide-react";
import { Fact, Modal } from "./common";
import { type Client, message } from "./client";
import { useText, timestamp } from "./i18n";
import {
  bytes,
  clients,
  ecosystemName,
  resources,
  routeKey,
  type Job,
  type Summary,
  type Sweep,
} from "./model";

function useStates() {
  const t = useText();
  return {
    completed: t("Completed", "已完成"),
    running: t("Running", "运行中"),
    partial_failed: t("Partial failure", "部分失败"),
    failed: t("Failed", "失败"),
    unchanged: t("Unchanged", "未变化"),
    updated: t("Updated", "已更新"),
  };
}
function Jobs({ jobs }: { jobs: Job[] }) {
  const t = useText(),
    states = useStates();
  return (
    <>
      <h2>{t("Refresh history", "刷新记录")}</h2>
      <p>
        {t(
          "Latest 50 jobs on this replica. Reload to update running jobs.",
          "显示本副本最近 50 个任务，重新加载可查看最新进度。",
        )}
      </p>
      {!jobs.length && <p>{t("No recent jobs.", "暂无任务。")}</p>}
      {jobs.map((job) => (
        <details key={job.refresh_id}>
          <summary>
            {ecosystemName(job.ecosystem)} / {job.route_id} · {job.refresh_id} ·{" "}
            <b className={job.status.includes("failed") ? "error" : ""}>{states[job.status]}</b> ·{" "}
            {timestamp(job.created_at_secs, t)}
          </summary>
          <dl>
            {job.results.map((r, i) => (
              <Fact
                key={i}
                label={r.resource}
                value={states[r.outcome] + (r.detail ? " · " + r.detail : "")}
              />
            ))}
          </dl>
        </details>
      ))}
    </>
  );
}
export function Operations({
  data,
  client,
  reload,
  eco,
  id,
}: {
  data: Summary;
  client: Client;
  reload: () => void;
  eco: string;
  id: string;
}) {
  const t = useText(),
    states = useStates(),
    c = data.cache,
    a = c.accounting,
    m = data.metrics;
  const allowed = data.routes.filter((r) => r.can_refresh);
  const [key, change] = useState("");
  const selected = allowed.find((r) => routeKey(r) === (key || eco + ":" + id)) ?? allowed[0];
  const [raw, setRaw] = useState("");
  const names = resources(raw);
  const [action, setAction] = useState<"gc" | "refresh">();
  const [busy, setBusy] = useState(false),
    [error, setError] = useState<unknown>();
  const [report, setReport] = useState<Sweep>(),
    [latest, setLatest] = useState<Job>();
  async function execute() {
    if (!action || busy) return;
    setBusy(true);
    setError(undefined);
    setReport(undefined);
    setLatest(undefined);
    try {
      if (action === "gc") setReport(await client.gc());
      else {
        setLatest(await client.refresh(selected, names));
        setRaw("");
      }
      reload();
    } catch (e) {
      setError(e);
    } finally {
      setAction(undefined);
      setBusy(false);
    }
  }
  const outcomes = [
    [t("Direct hits", "直接命中"), m.direct_hits],
    [t("Revalidated hits", "再验证命中"), m.revalidated_hits],
    [t("Full origin fetches", "完整回源"), m.origin_full_fetches],
    [t("Pass-through", "仅转发"), m.pass_through],
    [t("npm errors", "npm 错误"), m.npm_errors],
  ] as const;
  const total = outcomes.reduce((sum, [, n]) => sum + (n ?? 0), 0);
  return (
    <>
      <div className="title">
        <h1>{t("Operations", "运行管理")}</h1>
        <p>
          {t("Replica activity and shared storage at", "副本活动与共享存储，采样于")}{" "}
          {timestamp(c.sampled_at_secs, t)}
        </p>
      </div>
      <div className="ops">
        <section>
          <h2>{t("This replica", "当前副本")}</h2>
          <dl>
            <Fact
              label={t("Proxy status", "代理状态")}
              value={data.draining ? t("Draining", "排空中") : t("Ready", "就绪")}
            />
            <Fact
              label={t("Access mode", "接入方式")}
              value={data.data_plane_auth_mode === "open" ? t("Open", "开放") : "mTLS"}
            />
            <Fact label={t("Config revision", "配置版本")} value={data.config_revision} />
          </dl>
          <h3>{t("Request outcomes", "请求结果")}</h3>
          <div className="meter">
            {outcomes.map(([k, n], i) => (
              <span
                key={k}
                className={"s" + i}
                style={{ width: (total && n ? (n / total) * 100 : 0) + "%" }}
              />
            ))}
          </div>
          <dl>
            {outcomes.map(([k, n]) => (
              <Fact key={k} label={k} value={n ?? t("Unavailable", "不可用")} />
            ))}
            <Fact label={t("Cache served", "缓存返回")} value={bytes(m.cache_served_bytes)} />
            <Fact label={t("Origin body", "回源正文")} value={bytes(m.origin_body_bytes)} />
            <Fact label={t("Integrity failures", "完整性失败")} value={m.integrity_failures} />
            <Fact label={t("CAS conflicts", "CAS 冲突")} value={c.cas_conflicts} />
            <Fact label={t("Quota rejections", "配额拒绝")} value={c.quota_rejections} />
          </dl>
        </section>
        <section>
          <h2>{t("Shared cache", "共享缓存")}</h2>
          <dl>
            <Fact label={t("Storage epoch", "存储代次")} value={data.storage_epoch} />
            <Fact
              label={t("Readable shards", "可读分片")}
              value={c.readable_shards + " / " + c.shard_count}
            />
            <Fact label={t("Capacity", "总容量")} value={bytes(c.total_capacity_bytes)} />
            <Fact
              label={t("Published entries", "已发布条目")}
              value={c.degraded ? "—" : a.published_entries}
            />
            <Fact
              label={t("Active reservations", "有效预留")}
              value={c.degraded ? "—" : a.active_tickets}
            />
            <Fact
              label={t("Retiring objects", "待回收对象")}
              value={c.degraded ? "—" : a.retiring_objects}
            />
            <Fact
              label={t("Quarantined tickets", "隔离票据")}
              value={c.degraded ? "—" : a.quarantined_tickets}
            />
          </dl>
          <h3>{t("Garbage collection", "垃圾回收")}</h3>
          <p>
            {t(
              "Retire expired entries and reclaim eligible objects across all shards.",
              "在全部分片中移除过期条目，回收符合条件的对象。",
            )}
          </p>
          {data.can_gc ? (
            <button disabled={busy} onClick={() => setAction("gc")}>
              <Trash2 />
              {t("Run collection", "执行回收")}
            </button>
          ) : (
            <p>{t("Requires GC permission.", "需要 GC 权限。")}</p>
          )}
          {report && (
            <div role="status" className="gc-result">
              <p>
                {t("Reclaimed", "已回收")} {report.total_reclaimed_objects} ·{" "}
                {t("Failed shards", "失败分片")} {report.failed_shards}
              </p>
              {report.shards.map((s) => (
                <p key={s.shard_id}>
                  {t("Shard", "分片")} {s.shard_id} · {s.error ?? s.reclaimed_objects}
                </p>
              ))}
            </div>
          )}
        </section>
        <section className="wide">
          <h2>{t("Refresh resources", "刷新资源")}</h2>
          {selected ? (
            <>
              <p>
                {t(
                  "Revalidate specific resources before a CI run. Separate names with commas or new lines.",
                  "在 CI 开始前重新验证指定资源，多个名称用逗号或换行分隔。",
                )}
              </p>
              <div className="fields">
                <label>
                  {t("Route", "路由")}
                  <select
                    value={routeKey(selected)}
                    onChange={(e) => {
                      change(e.target.value);
                      setRaw("");
                    }}
                  >
                    {allowed.map((r) => (
                      <option key={routeKey(r)} value={routeKey(r)}>
                        {ecosystemName(r.ecosystem)} / {r.id}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  {t("Resources", "资源")}
                  <textarea
                    rows={2}
                    placeholder={clients[selected.ecosystem][2]}
                    value={raw}
                    onChange={(e) => setRaw(e.target.value)}
                  />
                </label>
              </div>
              {names.length > 256 && (
                <p role="alert" className="error">
                  {t("Limit each job to 256 resources.", "每次最多 256 个资源。")}
                </p>
              )}
              <button
                className="primary"
                disabled={busy || !names.length || names.length > 256}
                onClick={() => setAction("refresh")}
              >
                <RefreshCw />
                {t("Review refresh", "确认刷新范围")}
              </button>
            </>
          ) : (
            <p>
              {client.preview
                ? t(
                    "Connect with a scoped token to run a refresh.",
                    "连接具备路由权限的令牌后可执行刷新。",
                  )
                : t("No routes allow refresh for this token.", "此令牌没有可刷新的路由。")}
            </p>
          )}
          {latest && (
            <p role="status">
              {latest.refresh_id} · {states[latest.status]}
            </p>
          )}
          {error !== undefined && (
            <p role="alert" className="error">
              {message(error, t)}
            </p>
          )}
        </section>
        <section className="wide">
          <Jobs jobs={data.jobs} />
        </section>
      </div>
      {action && (
        <Modal
          title={
            action === "gc"
              ? t("Collect expired objects?", "回收过期对象？")
              : t("Refresh these resources?", "刷新以下资源？")
          }
          close={() => {
            if (!busy) setAction(undefined);
          }}
        >
          <p>
            {action === "gc"
              ? t(
                  "This removes eligible objects from shared storage across all shards. This cannot be undone.",
                  "此操作将删除共享存储所有分片中符合回收条件的对象，无法撤销。",
                )
              : ecosystemName(selected.ecosystem) + " / " + selected.id + " · " + names.length}
          </p>
          {action === "refresh" && <p className="path">{names.join(", ")}</p>}
          <div className="row">
            <button disabled={busy} onClick={() => setAction(undefined)}>
              {t("Cancel", "取消")}
            </button>
            <button className="primary" disabled={busy} onClick={() => void execute()}>
              {busy ? t("Running…", "正在执行…") : t("Confirm", "确认")}
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}
