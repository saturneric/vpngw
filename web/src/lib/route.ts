// The open tab, and anything a view wants to be linkable, lives in the URL hash —
// `#rules?domain=example.com` — so a reload keeps its place and one view can send the operator
// to the exact detail in another. A hash rather than a path because the daemon serves the
// embedded bundle from a fallback, and a hash never reaches it.

import { useCallback, useEffect, useState } from "react";

export const TABS = ["dashboard", "rules", "system", "config"] as const;
export type Tab = (typeof TABS)[number];

export interface Route {
  tab: Tab;
  params: URLSearchParams;
}

function parse(hash: string): Route {
  const [name, query = ""] = hash.replace(/^#/, "").split("?", 2);
  const tab = (TABS as readonly string[]).includes(name) ? (name as Tab) : "dashboard";
  return { tab, params: new URLSearchParams(query) };
}

/** The hash for a tab and its parameters, e.g. for an `<a href>`. */
export function href(tab: Tab, params?: Record<string, string | undefined>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params ?? {})) if (v) p.set(k, v);
  const qs = p.toString();
  return `#${tab}${qs ? `?${qs}` : ""}`;
}

/** The current route, kept in step with back/forward and with links followed elsewhere. */
export function useRoute(): [Route, (tab: Tab, params?: Record<string, string | undefined>) => void] {
  const [route, setRoute] = useState(() => parse(window.location.hash));

  useEffect(() => {
    const onChange = () => setRoute(parse(window.location.hash));
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);

  // Assigning the hash pushes a history entry and fires `hashchange`, which updates the state.
  const go = useCallback((tab: Tab, params?: Record<string, string | undefined>) => {
    window.location.hash = href(tab, params);
  }, []);

  return [route, go];
}
