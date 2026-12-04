// Shared pieces: icons, status pills, alerts, action buttons, grids.
import { useEffect, useRef, useState } from "preact/hooks";
import { BASE, SignedOut, copy, post, points, toast, upload, when } from "./lib.js";
import { go } from "./router.js";

const ic = (d, w = 1.8) => (p) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width={w} aria-hidden="true" {...p}>{d}</svg>
);
export const I = {
  grid: ic(<><rect x="3" y="3" width="7" height="7" rx="1.5" /><rect x="14" y="3" width="7" height="7" rx="1.5" /><rect x="3" y="14" width="7" height="7" rx="1.5" /><rect x="14" y="14" width="7" height="7" rx="1.5" /></>),
  plus: ic(<path d="M12 5v14M5 12h14" />, 2),
  box: ic(<><path d="M21 8 12 3 3 8v8l9 5 9-5z" /><path d="m3 8 9 5 9-5M12 13v8" /></>),
  shield: ic(<><path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6z" /><path d="m9 12 2 2 4-4" /></>),
  db: ic(<><ellipse cx="12" cy="5.5" rx="7.5" ry="2.5" /><path d="M4.5 5.5v13c0 1.4 3.4 2.5 7.5 2.5s7.5-1.1 7.5-2.5v-13M4.5 12c0 1.4 3.4 2.5 7.5 2.5s7.5-1.1 7.5-2.5" /></>),
  cloud: ic(<><path d="M7 18a4.5 4.5 0 0 1-.6-9 6 6 0 0 1 11.4 1.5A3.8 3.8 0 0 1 17.5 18z" /><path d="M12 11v5m-2.2-2.2L12 11l2.2 2.2" /></>),
  gear: ic(<><circle cx="12" cy="12" r="3" /><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1" /></>),
  out: ic(<path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 17l-5-5 5-5M5 12h11" />),
  sun: ic(<><circle cx="12" cy="12" r="4" /><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4" /></>),
  moon: ic(<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z" />),
  auto: ic(<><circle cx="12" cy="12" r="8.5" /><path d="M12 3.5v17a8.5 8.5 0 0 0 0-17z" fill="currentColor" /></>),
  ext: ic(<path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5" />, 2),
  node: () => <svg viewBox="0 0 24 24" fill="none" stroke="#5fa04e" stroke-width="1.8" aria-hidden="true"><path d="M12 2 3.5 7v10L12 22l8.5-5V7z" /><path d="M9.5 9.5v5l2.5 1.5 2.5-1.5" /></svg>,
  python: () => <svg viewBox="0 0 24 24" fill="none" stroke-width="1.8" aria-hidden="true"><path stroke="#4b8bbe" d="M12 3c-4 0-4 1.5-4 3v2h4.5M8 8H5.5C4 8 3 9.5 3 12s1 4 2.5 4H8v-2.5c0-1.5 1-2.5 2.5-2.5H14" /><path stroke="#ffd43b" d="M12 21c4 0 4-1.5 4-3v-2h-4.5M16 16h2.5c1.5 0 2.5-1.5 2.5-4s-1-4-2.5-4H16v2.5c0 1.5-1 2.5-2.5 2.5H10" /></svg>,
  static: () => <svg viewBox="0 0 24 24" fill="none" stroke="#e8a33d" stroke-width="1.8" aria-hidden="true"><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" /><path d="M14 3v6h6M9 14l-2 2 2 2M15 14l2 2-2 2" /></svg>,
  proxy: () => <svg viewBox="0 0 24 24" fill="none" stroke="#a78bfa" stroke-width="1.8" aria-hidden="true"><path d="M4 12h12M12 6l6 6-6 6" /><path d="M20 4v16" /></svg>,
};

export const Logo = () => (
  <svg class="logo" viewBox="0 0 24 24" aria-hidden="true">
    <path fill="currentColor" opacity=".5" d="M12.2 3.2A8.9 8.9 0 1 0 20.8 13.6L18.9 13A7.1 7.1 0 1 1 12.2 3.2Z" />
    <path fill="currentColor" transform="translate(19 7.3) rotate(-16) scale(.72)" d="M0-6.5.9-3 2.4-1.6 1.1-1.2 5.5 3.2V4L1.4 3.4 2.6 5.4V6L.6 5.4 0 6-.6 5.4-2.6 6V5.4L-1.4 3.4-5.5 4V3.2L-1.1-1.2-2.4-1.6-.9-3Z" />
  </svg>
);

export const Status = ({ s }) => (
  <span class={"pill " + (s === "active" ? "ok" : s === "failed" ? "bad" : s === "activating" || s === "no release" ? "warn" : "")}>{s}</span>
);
export const Alert = ({ kind = "error", children }) => children ? <div class={"alert " + kind} role={kind === "error" ? "alert" : undefined}>{children}</div> : null;
export const Ext = ({ href, children }) => <a href={href} target="_blank" rel="noopener noreferrer" title={href}><span>{children}</span><I.ext /></a>;
export const Time = ({ t }) => <time dateTime={t}>{when(t)}</time>;

export function CodeCopy({ text, big }) {
  return <div class="code"><code class={big ? "big-code" : ""}>{text}</code><button type="button" class="btn sm" onClick={() => copy(text)}>Copy</button></div>;
}

export function PageHead({ title, eyebrow, back, sub, children }) {
  return (
    <header class="page-h">
      <div>
        {back && <a class="back" href={BASE + back[0]}>← {back[1]}</a>}
        {eyebrow && <p class="eyebrow">{eyebrow}</p>}
        <h1>{title}</h1>
        {sub && <p class="muted">{sub}</p>}
      </div>
      {children}
    </header>
  );
}

export const Card = ({ title, sub, id, danger, children }) => (
  <section class={"card" + (danger ? " danger" : "")} id={id}>
    {(title || sub) && <div class="card-h"><div>{title && <h2>{title}</h2>}{sub && <p class="muted">{sub}</p>}</div></div>}
    {children}
  </section>
);

// useAct runs an in-page action (POST returning JSON) with a busy flag.
// Errors become toasts; a signed-out session goes back to the login page.
export function useAct() {
  const [busy, setBusy] = useState(false);
  const [out, setOut] = useState(null);
  async function run(fn, { confirm } = {}) {
    if (confirm && !window.confirm(confirm)) return;
    setBusy(true);
    try {
      const r = await fn();
      setOut(r);
      return r;
    } catch (e) {
      if (e instanceof SignedOut) return go(BASE + "/login");
      toast(e.message, "bad");
    } finally {
      setBusy(false);
    }
  }
  return { busy, out, setOut, run, post: (url, body, o) => run(() => post(url, body), o) };
}

// Act is a button that POSTs and shows the result below it.
export function Act({ url, body, label, busyText = "Working…", confirm, cls = "btn", show = OpResult, done }) {
  const a = useAct();
  return (
    <>
      <div class="row">
        <button type="button" class={cls} disabled={a.busy} onClick={async () => { const r = await a.post(url, body, { confirm }); if (r !== undefined) done?.(r); }}>{label}</button>
        {a.busy && <span class="busy">{busyText}</span>}
      </div>
      {a.out != null && show({ r: a.out })}
    </>
  );
}

// ActForm submits its own fields to an action endpoint and shows the result.
export function ActForm({ url, cls = "stack", confirm, files, busyText = "Working…", show = OpResult, done, children, button }) {
  const a = useAct();
  const [pct, setPct] = useState(null);
  async function submit(e) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const r = await a.run(() => (files ? upload(url, f, setPct) : post(url, f)), { confirm });
    setPct(null);
    if (r !== undefined) done?.(r, e.target);
  }
  return (
    <>
      <form class={cls} onSubmit={submit} data-local>
        {children}
        <div class="row">
          {button}
          {a.busy && <span class="busy">{pct != null && pct < 100 ? <><progress max="100" value={pct} />Uploading {pct}%</> : busyText}</span>}
        </div>
      </form>
      {a.out != null && show({ r: a.out })}
    </>
  );
}

export function OpResult({ r }) {
  if (typeof r === "string") return <pre class="log">{r}</pre>;
  return (
    <div class="stack">
      {r.Err ? <Alert><strong>Failed:</strong> {r.Err}</Alert> : r.OK ? <Alert kind="ok">{r.Msg}</Alert> : null}
      {r.Log && <pre class="log">{r.Log}</pre>}
    </div>
  );
}

// usePoll fetches url now and every ms while mounted.
export function usePoll(url, ms, init) {
  const [v, setV] = useState(init);
  useEffect(() => {
    let live = true;
    const tick = () => fetch(url, { headers: { Accept: "application/json" } })
      .then((r) => (r.ok ? r.json() : null)).then((d) => live && d != null && setV(d)).catch(() => {});
    tick();
    const t = setInterval(() => document.visibilityState === "visible" && tick(), ms);
    return () => { live = false; clearInterval(t); };
  }, [url]);
  return v;
}

export function Log({ text }) {
  const ref = useRef();
  useEffect(() => { if (ref.current) ref.current.scrollTop = ref.current.scrollHeight; }, [text]);
  return <pre class="log" ref={ref}>{text || "No log lines yet."}</pre>;
}

export function Spark({ vals, top, w = 300, h = 48, cls = "spark" }) {
  const p = points(vals, w, h, top);
  if (!p) return cls === "spark" ? <div class="spark-empty">collecting…</div> : null;
  return <svg class={cls} viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" aria-hidden="true"><polyline points={p} /></svg>;
}

export function Grid({ r }) {
  return (
    <div class="table-wrap"><table class="table grid-data">
      <thead><tr>{r.columns.map((c) => <th>{c}</th>)}</tr></thead>
      <tbody>{(r.rows || []).map((row) => <tr>{row.map((c) => <td title={c ?? undefined}>{c ?? <span class="null">NULL</span>}</td>)}</tr>)}</tbody>
    </table></div>
  );
}

// GoLive picks when an uploaded/built release goes live. The picker shows
// local time; "at" carries UTC to the server.
export function GoLive() {
  const [mode, setMode] = useState("live");
  const [at, setAt] = useState("");
  return (
    <div class="row golive">
      <label class="row">Go live
        <select name="golive" value={mode} onChange={(e) => setMode(e.target.value)}>
          <option value="live">right away</option>
          <option value="stage">later (stage only)</option>
          <option value="schedule">at a set time</option>
        </select></label>
      {mode === "schedule" && <input type="datetime-local" required aria-label="Go-live time (your local time)" onInput={(e) => { const d = new Date(e.target.value); setAt(isNaN(d) ? "" : d.toISOString()); }} />}
      <input type="hidden" name="at" value={at} />
    </div>
  );
}

// Tabs shows one panel at a time; the choice lives in the URL hash.
export function Tabs({ tabs }) {
  const ids = tabs.filter(Boolean);
  const [cur, setCur] = useState(() => (ids.some((t) => "#" + t[0] === location.hash) ? location.hash.slice(1) : ids[0][0]));
  const pick = (id) => { setCur(id); history.replaceState(history.state, "", "#" + id); };
  const tab = ids.find((t) => t[0] === cur) || ids[0];
  return (
    <>
      <nav class="tabs" aria-label="Sections">
        {ids.map(([id, label]) => <button type="button" aria-current={id === tab[0] ? "page" : undefined} onClick={() => pick(id)}>{label}</button>)}
      </nav>
      <div class="tab-panels">{tab[2]()}</div>
    </>
  );
}
