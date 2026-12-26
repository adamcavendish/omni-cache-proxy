import { useEffect, useRef, useState } from "react";
import { createClient } from "./client";
import type { Summary } from "./model";
import { sample } from "./sample";

const key = "ocp.console.token";

// Only install a new session after its overview succeeds. An obsolete request
// cannot repopulate the screen after disconnect or a change of credentials.
export function useSession() {
  const [client, setClient] = useState(() => createClient(sessionStorage.getItem(key) ?? ""));
  const [summary, setSummary] = useState<Summary | undefined>(() =>
    client.preview ? sample : undefined,
  );
  const [busy, setBusy] = useState(!client.preview),
    [error, setError] = useState<unknown>();
  const [tick, reload] = useState(0);
  const [authError, setAuthError] = useState<unknown>(),
    [connecting, setConnecting] = useState(false);
  const connection = useRef<AbortController | null>(null);
  useEffect(() => {
    if (client.preview || !busy) return;
    const ac = new AbortController();
    void client
      .summary(ac.signal)
      .then(
        (data) => {
          if (!ac.signal.aborted) {
            setSummary(data);
            setError(undefined);
          }
        },
        (e) => {
          if (!ac.signal.aborted) {
            setError(e);
            setSummary(undefined);
          }
        },
      )
      .finally(() => {
        if (!ac.signal.aborted) setBusy(false);
      });
    return () => ac.abort();
  }, [client, busy, tick]);
  function refresh() {
    setBusy(true);
    reload((i) => i + 1);
  }
  function switchSession(token: string, data: Summary) {
    if (token) sessionStorage.setItem(key, token);
    else sessionStorage.removeItem(key);
    setBusy(false);
    setError(undefined);
    setSummary(data);
    setClient(createClient(token));
    location.hash = "cache";
  }
  function closeConnection() {
    connection.current?.abort();
    setConnecting(false);
    setAuthError(undefined);
  }
  async function connect(raw: string, done: () => void) {
    const token = raw.trim();
    if (!token) return;
    connection.current?.abort();
    const ac = new AbortController();
    connection.current = ac;
    setConnecting(true);
    setAuthError(undefined);
    try {
      const data = await createClient(token).summary(ac.signal);
      if (!ac.signal.aborted) {
        switchSession(token, data);
        done();
      }
    } catch (e) {
      if (!ac.signal.aborted) setAuthError(e);
    } finally {
      if (!ac.signal.aborted) setConnecting(false);
    }
  }
  return {
    client,
    summary,
    busy,
    error,
    tick,
    refresh,
    disconnect: () => switchSession("", sample),
    connect,
    closeConnection,
    authError,
    connecting,
  };
}
