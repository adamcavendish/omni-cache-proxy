import { useState, useEffect } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  ArrowRight,
  Database,
  Globe2,
  LogOut,
  LogIn,
  RefreshCw,
  Terminal,
} from "lucide-react";
import { message } from "./client";
import { language, timestamp, type Text } from "./i18n";
import { Modal } from "./common";
import { Theme } from "./Theme";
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
    signOut,
    signIn,
    cancelSignIn,
    authError,
    signingIn,
  } = useSession();
  const [showLogin, setShowLogin] = useState(false);
  const [hash, setHash] = useState(location.hash);
  const [path, query = ""] = hash.slice(1).split("?");
  const [page, eco = "", id = ""] = path.split("/");
  const isSetup = page === "setup",
    isOps = page === "operations";
  const title = isSetup
    ? t("Client setup", "客户端配置")
    : isOps
      ? t("Operations", "运行管理")
      : t("Cache explorer", "缓存浏览");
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
    cancelSignIn();
    setShowLogin(false);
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
            <button className="quiet" onClick={() => setLocale(locale === "en" ? "zh" : "en")}>
              <Globe2 />
              {t("中文", "EN")}
            </button>
            <Theme />
            {client.signedIn ? (
              <button onClick={signOut}>
                <LogOut />
                {t("Sign out", "退出登录")}
              </button>
            ) : (
              <button onClick={() => setShowLogin(true)}>
                <LogIn />
                {t("Sign in", "登录")}
              </button>
            )}
          </div>
        </div>
      </header>
      <main className="shell">
        {error !== undefined && (
          <div role="alert" className="notice error">
            {message(error, t)}{" "}
            <button onClick={refresh} disabled={busy}>
              {t("Retry", "重试")}
            </button>
          </div>
        )}
        {!summary && !error && <p role="status">{t("Loading…", "加载中…")}</p>}
        {summary && (
          <div key={client.signedIn ? "authenticated" : "anonymous"}>
            <div className="title spread">
              <h1>{title}</h1>
              <div className="row">
                {isOps && (
                  <span className="sample-time">
                    {t("Updated", "更新于")} {timestamp(summary.cache.sampled_at_secs, t)}
                  </span>
                )}
                <button disabled={busy} onClick={refresh}>
                  <RefreshCw className={busy ? "spin" : ""} />
                  {t("Reload", "重新加载")}
                </button>
              </div>
            </div>
            {summary.draining && (
              <p className="notice" role="alert">
                {t(
                  "This replica is draining and will shut down shortly.",
                  "当前副本正在排空，即将停止服务。",
                )}
              </p>
            )}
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
              <Operations
                key={eco + "/" + id}
                data={summary}
                client={client}
                reload={refresh}
                eco={eco}
                id={id}
              />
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
      {showLogin && (
        <Modal title={t("Sign in", "登录")} close={close}>
          <p>
            {t(
              "The token stays in this tab until you sign out or close it.",
              "令牌仅保存在此标签页中，退出登录或关闭标签页后清除。",
            )}
          </p>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const raw = new FormData(e.currentTarget).get("token");
              if (typeof raw === "string") void signIn(raw, () => setShowLogin(false));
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
            <button className="primary" disabled={signingIn}>
              {signingIn ? t("Signing in…", "正在登录…") : t("Sign in", "登录")}
              <ArrowRight />
            </button>
          </form>
        </Modal>
      )}
    </language.Provider>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
