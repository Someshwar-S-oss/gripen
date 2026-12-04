// Client-side navigation. Every panel URL answers JSON when asked
// ({page, title, user, flash, data}); links and plain POST forms under
// /admin are intercepted and turned into fetches, so the server keeps
// owning routing, redirects and flash messages.
import { signal } from "./signal.js";
import { BASE, SignedOut, request, toast } from "./lib.js";

export const view = signal(null); // current page JSON plus a mount counter
export const loading = signal(false);
let seq = 0;

export async function go(url, { method = "GET", body, replace = false } = {}) {
  const target = new URL(url, location.href);
  loading.set(true);
  try {
    const r = await request(target.href, { method, body });
    const d = r.data;
    if (!d || typeof d !== "object" || !d.page) {
      // Not a page (a plain-text answer from an action): show it.
      if (typeof d === "string" && d.trim()) toast(d.trim());
      return;
    }
    // Same page after a POST round trip: keep the tab the user was on.
    const keepHash = r.url.pathname === location.pathname ? location.hash : target.hash;
    if (method === "GET" || r.redirected) {
      const next = r.url.pathname + r.url.search + keepHash;
      if (next !== location.pathname + location.search + location.hash || replace) {
        history[replace || next === location.pathname + location.search + location.hash ? "replaceState" : "pushState"](null, "", next);
      }
    }
    const samePage = view.get()?.page === d.page && r.url.pathname === location.pathname;
    view.set({ ...d, seq: ++seq });
    document.title = (d.title ? d.title + " · " : "") + "Gripen";
    if (!samePage && !location.hash) scrollTo(0, 0);
    if (d.flash) toast(d.flash);
  } catch (e) {
    if (e instanceof SignedOut) {
      if (!location.pathname.startsWith(BASE + "/login")) go(BASE + "/login", { replace: true });
      return;
    }
    toast(e.message || "Request failed", "bad");
  } finally {
    loading.set(false);
  }
}

export const reload = () => go(location.pathname + location.search + location.hash, { replace: true });

const ours = (u) => u.origin === location.origin && (u.pathname === BASE || u.pathname.startsWith(BASE + "/")) && !u.pathname.startsWith(BASE + "/assets/");

export function start() {
  document.addEventListener("click", (e) => {
    const a = e.target.closest?.("a[href]");
    if (!a || e.defaultPrevented || e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    if (a.target || a.hasAttribute("download") || a.dataset.native != null) return;
    const u = new URL(a.href);
    if (!ours(u)) return;
    if (u.pathname === location.pathname && u.search === location.search && u.hash) return;
    e.preventDefault();
    go(u.href);
  }, true);

  document.addEventListener("submit", (e) => {
    const f = e.target;
    if (e.defaultPrevented || f.dataset.local != null) return;
    const action = new URL(e.submitter?.getAttribute("formaction") ? e.submitter.formAction : f.action);
    if (!ours(action)) return;
    e.preventDefault();
    const ask = e.submitter?.dataset.confirm || f.dataset.confirm;
    if (ask && !confirm(ask)) return;
    const method = (f.getAttribute("method") || "get").toUpperCase();
    const body = new FormData(f, e.submitter);
    if (method === "GET") {
      action.search = new URLSearchParams(body).toString();
      return go(action.href);
    }
    go(action.href, { method, body });
  });

  addEventListener("popstate", () => go(location.href, { replace: true }));
  go(location.href, { replace: true });
}
