// Talking to the panel, and small formatting helpers.
import { signal } from "./signal.js";

export const BASE = "/admin";

export class SignedOut extends Error {}

// request sends a same-origin request asking for JSON. Redirects are
// followed by the browser; the final URL tells the router where we are.
export async function request(url, { method = "GET", body } = {}) {
  const init = { method, headers: { Accept: "application/json" }, credentials: "same-origin" };
  if (body instanceof FormData) {
    // urlencoded unless there's a file: the handlers read either.
    const hasFile = [...body.values()].some((v) => v instanceof File && v.name);
    init.body = hasFile ? body : new URLSearchParams(body);
  } else if (body) {
    init.body = new URLSearchParams(body);
  }
  const res = await fetch(url, init);
  if (res.status === 401) throw new SignedOut();
  const type = res.headers.get("Content-Type") || "";
  const data = type.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) throw new Error(typeof data === "string" ? data.trim() : data.error || res.statusText);
  return { data, url: new URL(res.url), redirected: res.redirected };
}

export const post = (url, body) => request(url, { method: "POST", body: body || {} }).then((r) => r.data);
export const get = (url) => request(url).then((r) => r.data);

// upload posts a multipart form with progress (fetch can't report upload progress).
export function upload(url, form, onProgress) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("POST", url);
    x.setRequestHeader("Accept", "application/json");
    x.upload.onprogress = (e) => e.lengthComputable && onProgress?.(Math.round((e.loaded / e.total) * 100));
    x.onload = () => {
      if (x.status === 401) return reject(new SignedOut());
      let d = x.responseText;
      try { d = JSON.parse(d); } catch {}
      x.status < 400 ? resolve(d) : reject(new Error(typeof d === "string" ? d : d.error));
    };
    x.onerror = () => reject(new Error("upload failed: network error"));
    x.send(form);
  });
}

// --- toasts ---
export const toasts = signal([]);
let tid = 0;
export function toast(msg, kind) {
  if (!msg) return;
  kind ||= /^(not |couldn't|failed|delete failed|.*: (bad|invalid|no such))|failed|error|wrong/i.test(msg) ? "bad" : "ok";
  const id = ++tid;
  toasts.set([...toasts.get(), { id, msg, kind }]);
  setTimeout(() => dismiss(id), kind === "bad" ? 12000 : 7000);
}
export const dismiss = (id) => toasts.set(toasts.get().filter((t) => t.id !== id));

// --- formatting ---
export const mb = (b) => Math.round((b || 0) / 1048576);
export const gb = (b) => ((b || 0) / 1073741824).toFixed(1);
export const pct = (a, b) => Math.round(((a || 0) / Math.max(b || 0, 1)) * 100);
export function rate(bps = 0) {
  if (bps >= 1048576) return (bps / 1048576).toFixed(1) + " MB/s";
  if (bps >= 1024) return Math.round(bps / 1024) + " KB/s";
  return Math.round(bps) + " B/s";
}
export function dur(ns = 0) {
  const m = Math.floor(ns / 6e10), h = Math.floor(m / 60);
  if (h >= 48) return Math.floor(h / 24) + "d";
  if (h >= 1) return `${h}h ${m % 60}m`;
  return m + "m";
}
export function size(b = 0) {
  return b < 1048576 ? Math.round(b / 1024) + " KB" : (b / 1048576).toFixed(1) + " MB";
}
// relTime: release ID 20261203-150405 (UTC) -> local readable time.
export function relTime(id) {
  const m = /^(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)(\d\d)$/.exec(id || "");
  if (!m) return id || "";
  return when(new Date(Date.UTC(m[1], m[2] - 1, m[3], m[4], m[5], m[6])));
}
export function when(t) {
  const d = t instanceof Date ? t : new Date(t);
  if (isNaN(d) || d.getFullYear() < 2000) return "—";
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
export function ago(t) {
  const s = (Date.now() - new Date(t)) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return Math.floor(s / 60) + " min ago";
  if (s < 86400) return Math.floor(s / 3600) + " h ago";
  return Math.floor(s / 86400) + " d ago";
}
export const typeName = (t) => ({ node: "Node.js", python: "Python", static: "Static", proxy: "Proxy" })[t] || t;

// points turns a series into an SVG polyline in a w×h box.
export function points(vals, w, h, top = 0) {
  if (!vals || vals.length < 2) return "";
  const t = Math.max(top, ...vals, 1e-9);
  const step = w / (vals.length - 1);
  return vals.map((v, i) => `${(i * step).toFixed(1)},${(h - 1 - Math.min(v / t, 1) * (h - 2)).toFixed(1)}`).join(" ");
}

export const copy = (text) => navigator.clipboard?.writeText(text).then(() => toast("Copied to the clipboard."));
