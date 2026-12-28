import { useState, useEffect } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  ArrowRight,
  BookOpen,
  Database,
  Globe2,
  LogOut,
  Plug,
  RefreshCw,
  Terminal,
  Eye,
} from "lucide-react";
import { message } from "./client";
import { language, type Text } from "./i18n";
import { Modal } from "./common";
import { useSession } from "./session";
import { Explorer } from "./cache/Explorer";
import { Setup } from "./setup/Setup";
import { Operations } from "./Operations";
import "./console.css";
import "./cache/explorer.css";
import "./setup/setup.css";
import "./operations.css";
import "./responsive.css";

const translate: Record<string, Text> = { en: (en) => en, zh: (_, zh) => zh };
function App() {
  const [locale, setLocale] = useState(
    () =>
      localStorage.getItem("ocp.language") ?? (navigator.language.startsWith("zh") ? "zh" : "en"),
  );
  const t = translate[locale] ?? translate.en;
  const {
    client,
    summary,
    busy,
    error,
    tick,
    refresh,
    disconnect,
    connect,
    closeConnection,
    authError,
    connecting,
  } = useSession();
  const [modal, setModal] = useState<"connect" | "guide" | null>(null);
  const [hash, setHash] = useState(location.hash);
  const [path, query = ""] = hash.slice(1).split("?");
  const [page, eco = "", id = ""] = path.split("/");
  const isSetup = page === "setup",
    isOps = page === "operations";
  const nav = [
    [!isSetup && !isOps, "#cache", Database, t("Cache", "缓存浏览")],
    [isSetup, "#setup", Terminal, t("Client setup", "客户端配置")],
    [isOps, "#operations", Activity, t("Operations", "运行管理")],
  ] as const;
  useEffect(() => {
    document.documentElement.lang = locale === "zh" ? "zh-CN" : "en";
    localStorage.setItem("ocp.language", locale);
  }, [locale]);
  useEffect(() => {
    function navigate() {
      setHash(location.hash);
      window.scrollTo(0, 0);
    }
    window.addEventListener("hashchange", navigate);
    return () => window.removeEventListener("hashchange", navigate);
  }, []);
  function close() {
    closeConnection();
    setModal(null);
  }
  return (
    <language.Provider value={t}>
      <header>
        <div className="shell mast">
          <a className="brand" href="#cache">
            <img src="/logo.svg" alt="" width="32" height="32" />
            <span>Omni Cache Proxy</span>
          </a>
          <nav>
            {nav.map(([active, href, Icon, name]) => (
              <a key={href} href={href} aria-current={active ? "page" : undefined}>
                <Icon />
                {name}
              </a>
            ))}
          </nav>
          <div className="row tools">
            <button
              className="quiet"
              onClick={() => setModal("guide")}
              aria-label={t("Guide", "使用指南")}
            >
              <BookOpen />
              <span>{t("Guide", "使用指南")}</span>
            </button>
            <button className="quiet" onClick={() => setLocale(locale === "en" ? "zh" : "en")}>
              <Globe2 />
              {t("中文", "EN")}
            </button>
            {!client.preview ? (
              <button onClick={disconnect}>
                <LogOut />
                {t("Disconnect", "断开连接")}
              </button>
            ) : (
              <button className="primary" onClick={() => setModal("connect")}>
                <Plug />
                {t("Connect", "连接实例")}
              </button>
            )}
          </div>
        </div>
      </header>
      <main className="shell">
        <div className="context spread">
          {client.preview ? (
            <div className="row">
              <Eye />
              <b>{t("Preview", "预览模式")}</b>
              <span>
                {t(
                  "Sample data only. Connect to inspect your own cache.",
                  "当前为示例数据，连接实例后可浏览真实缓存。",
                )}
              </span>
            </div>
          ) : (
            <div className="row">
              <span className={"dot " + (!summary || summary.draining ? "warn" : "")} />
              <b>
                {summary
                  ? summary.draining
                    ? t("Draining", "排空中")
                    : t("Connected", "已连接")
                  : t("Live", "实时模式")}
              </b>
              <span>{summary?.public_base_url ?? location.host}</span>
            </div>
          )}
          {client.preview ? (
            <button className="text" onClick={() => setModal("guide")}>
              {t("Get started", "开始使用")}
              <ArrowRight />
            </button>
          ) : (
            <button className="text" disabled={busy} onClick={refresh}>
              <RefreshCw className={busy ? "spin" : ""} />
              {t("Reload", "重新加载")}
            </button>
          )}
        </div>
        {error !== undefined && (
          <div role="alert" className="notice error">
            {message(error, t)}{" "}
            <button onClick={() => setModal("connect")}>{t("Reconnect", "重新连接")}</button>
          </div>
        )}
        {!summary && !error && (
          <p role="status">{t("Reading the cache ledger…", "正在读取缓存账本…")}</p>
        )}
        {summary && (
          <div key={client.preview ? "preview" : "live"}>
            {summary.cache.degraded && (
              <p className="notice" role="alert">
                {t(
                  "Storage degraded. Some shards are unreadable. Total usage is unknown.",
                  "存储降级，部分分片无法读取，总用量未知。",
                )}
              </p>
            )}
            {isSetup ? (
              <Setup data={summary} eco={eco} id={id} query={query} />
            ) : isOps ? (
              <Operations data={summary} client={client} reload={refresh} eco={eco} id={id} />
            ) : (
              <Explorer
                key={eco + "/" + id}
                data={summary}
                client={client}
                eco={eco}
                id={id}
                tick={tick}
              />
            )}
          </div>
        )}
      </main>
      {modal === "connect" && (
        <Modal title={t("Connect to this proxy", "连接当前代理")} close={close}>
          <p>
            {t(
              "Use the read or refresh token issued by your administrator. It stays in this browser tab until you disconnect or close it.",
              "使用管理员签发的只读或刷新令牌。令牌仅保存在此标签页中，断开连接或关闭标签页后清除。",
            )}
          </p>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const raw = new FormData(e.currentTarget).get("token");
              if (typeof raw === "string") void connect(raw, () => setModal(null));
            }}
          >
            <label>
              {t("Admin token", "管理令牌")} · {location.host}
              <input
                name="token"
                required
                pattern={".*\\S.*"}
                type="password"
                autoComplete="off"
                autoFocus
              />
            </label>
            {authError !== undefined && (
              <p role="alert" className="error">
                {message(authError, t)}
              </p>
            )}
            <button className="primary" disabled={connecting}>
              {connecting ? t("Connecting…", "正在连接…") : t("Connect", "连接实例")}
              <ArrowRight />
            </button>
          </form>
        </Modal>
      )}
      {modal === "guide" && (
        <Modal title={t("Your first cache hit", "首次命中缓存")} close={close}>
          <ol className="guide">
            <li>
              <b>{t("Connect to the admin listener", "连接管理端口")}</b>
              <p>
                {t(
                  "Use a read token to explore. Preview uses fictional routes and runs no commands.",
                  "用只读令牌浏览实际数据。预览模式使用示例路由，不会执行命令。",
                )}
              </p>
            </li>
            <li>
              <b>{t("Configure one client", "配置一个客户端")}</b>
              <p>
                {t(
                  "Choose a tool and route. Edit the example, then copy the generated command or file to your build environment.",
                  "选择工具和路由，修改示例，将生成的命令或文件复制到构建环境。",
                )}
              </p>
            </li>
            <li>
              <b>{t("Check what was cached", "核对缓存结果")}</b>
              <p>
                {t(
                  "Run the verification step with a fresh client cache. Reload Cache and search for the package. Check replica counters under Operations. Private requests are forwarded only.",
                  "使用全新的本地缓存执行验证命令。重新加载缓存页并搜索包名，在运行管理中检查副本计数。私有请求仅转发。",
                )}
              </p>
            </li>
          </ol>
          <div className="row">
            {client.preview && (
              <button onClick={() => setModal("connect")}>{t("Connect", "连接实例")}</button>
            )}
            <a className="button primary" href="#setup" onClick={close}>
              {t("Set up a client", "配置客户端")}
              <ArrowRight />
            </a>
          </div>
        </Modal>
      )}
    </language.Provider>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
