import type { Job, Page, Summary, Sweep, Route } from "./model";
import { sample, examplePage, exampleVersions } from "./sample";
import type { Text } from "./i18n";

class HttpError extends Error {
  constructor(readonly status: number) {
    super(String(status));
  }
}
export function message(e: unknown, t: Text) {
  if (e instanceof HttpError) {
    switch (e.status) {
      case 401:
        return t(
          "Token rejected. Check your admin token and reconnect.",
          "令牌无效，请核对管理令牌并重新连接。",
        );
      case 403:
        return t("This token lacks permission for this action.", "当前令牌没有执行此操作的权限。");
      case 404:
        return t("No longer available. Reload the latest entries.", "记录已不可用，请重新加载。");
      case 429:
        return t("Too many active jobs. Try again later.", "正在运行的任务过多，请稍后重试。");
      case 400:
        return t("Check the resource names and request limits.", "请检查资源名称和请求限制。");
      default:
        return (
          t(
            "Service unavailable. Retry or check the admin listener.",
            "服务不可用，请重试或检查管理端口。",
          ) +
          " HTTP " +
          e.status
        );
    }
  }
  return t(
    "Could not reach the proxy. Check the connection and retry.",
    "无法连接代理，请检查网络后重试。",
  );
}
export function createClient(token: string) {
  async function request<T>(path: string, signal?: AbortSignal, body?: unknown): Promise<T> {
    if (!token) throw new Error("Preview is read-only");
    const res = await fetch("/admin/api/" + path, {
      method: body === undefined ? "GET" : "POST",
      headers: {
        Authorization: "Bearer " + token,
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body: JSON.stringify(body),
      signal: signal
        ? AbortSignal.any([signal, AbortSignal.timeout(45000)])
        : AbortSignal.timeout(45000),
      cache: "no-store",
      redirect: "error",
    });
    if (!res.ok) throw new HttpError(res.status);
    return (await res.json()) as T;
  }
  return {
    preview: !token,
    summary: (signal?: AbortSignal) =>
      token ? request<Summary>("overview", signal) : Promise.resolve(sample),
    inventory: (params: URLSearchParams, signal?: AbortSignal) =>
      token
        ? request<Page>("cache?" + params.toString(), signal)
        : Promise.resolve(examplePage(params)),
    versions: (shard: number, generation: number, signal?: AbortSignal) =>
      token
        ? request<string[]>(`cache/${shard}/${generation}/versions`, signal)
        : Promise.resolve(exampleVersions(generation)),
    refresh: (r: Route, resources: string[]) =>
      request<Job>("refresh?wait=true&timeout_secs=10", undefined, {
        ecosystem: r.ecosystem,
        route_id: r.id,
        resources,
      }),
    gc: () => request<Sweep>("gc", undefined, {}),
  };
}
export type Client = ReturnType<typeof createClient>;
