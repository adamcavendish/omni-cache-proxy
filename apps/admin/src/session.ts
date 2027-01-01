import { useEffect, useRef, useState } from "react";
import { createClient, type Client } from "./client";
import type { Summary } from "./model";

const key = "ocp.console.token";

// Only install a new session after its overview succeeds. An obsolete request
// cannot repopulate the screen after sign-out or a change of credentials.
export function useSession() {
  const [client, setClient] = useState(() => createClient(sessionStorage.getItem(key) ?? ""));
  const [summary, setSummary] = useState<Summary>();
  const [busy, setBusy] = useState(true),
    [error, setError] = useState<unknown>();
  const [tick, reload] = useState(0);
  const [authError, setAuthError] = useState<unknown>(),
    [signingIn, setSigningIn] = useState(false);
  const signInRequest = useRef<AbortController | null>(null);
  useEffect(() => {
    if (!busy) return;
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
  function switchSession(token: string, next: Client, data?: Summary) {
    if (token) sessionStorage.setItem(key, token);
    else sessionStorage.removeItem(key);
    setBusy(!data);
    setError(undefined);
    setSummary(data);
    setClient(next);
  }
  function cancelSignIn() {
    signInRequest.current?.abort();
    setSigningIn(false);
    setAuthError(undefined);
  }
  async function signIn(raw: string, done: () => void) {
    const token = raw.trim();
    if (!token) return;
    signInRequest.current?.abort();
    const ac = new AbortController();
    signInRequest.current = ac;
    setSigningIn(true);
    setAuthError(undefined);
    try {
      const next = createClient(token);
      const data = await next.summary(ac.signal);
      if (!ac.signal.aborted) {
        switchSession(token, next, data);
        done();
      }
    } catch (e) {
      if (!ac.signal.aborted) setAuthError(e);
    } finally {
      if (!ac.signal.aborted) setSigningIn(false);
    }
  }
  return {
    client,
    summary,
    busy,
    error,
    tick,
    refresh,
    signOut: () => switchSession("", createClient("")),
    signIn,
    cancelSignIn,
    authError,
    signingIn,
  };
}
