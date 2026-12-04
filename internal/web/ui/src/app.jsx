import { BASE, dismiss, toasts } from "./lib.js";
import { loading, view } from "./router.js";
import { nextTheme, theme } from "./theme.js";
import { I, Logo } from "./ui.jsx";
import { Login, Setup } from "./pages/auth.jsx";
import { Dashboard } from "./pages/dashboard.jsx";
import { SiteNew } from "./pages/sitenew.jsx";
import { Site } from "./pages/site.jsx";
import { Account, Runtimes, Security, Settings } from "./pages/server.jsx";
import { Backups, Databases, DbBrowse } from "./pages/data.jsx";

const pages = {
  login: Login, setup: Setup, dashboard: Dashboard, site_new: SiteNew, site: Site,
  runtimes: Runtimes, account: Account, security: Security, settings: Settings,
  backups: Backups, databases: Databases, db_browse: DbBrowse,
};

const nav = [
  ["/", "Overview", I.grid, ["dashboard", "site"]],
  ["/sites/new", "New site", I.plus, ["site_new"]],
  "Data",
  ["/databases", "Databases", I.db, ["databases", "db_browse"]],
  ["/backups", "Backups", I.cloud, ["backups"]],
  "Server",
  ["/runtimes", "Runtimes", I.box, ["runtimes"]],
  ["/security", "Security", I.shield, ["security"]],
  ["/settings", "Settings", I.gear, ["settings"]],
];

function Toasts() {
  const list = toasts.use();
  return (
    <div class="toasts" role="status" aria-live="polite">
      {list.map((t) => (
        <div class={"toast " + t.kind} key={t.id}>
          <span>{t.msg}</span>
          <button type="button" class="toast-x" aria-label="Dismiss" onClick={() => dismiss(t.id)}>×</button>
        </div>
      ))}
    </div>
  );
}

function ThemeButton() {
  const t = theme.use();
  const Icon = { system: I.auto, light: I.sun, dark: I.moon }[t];
  const label = `Theme: ${t}. Click to change.`;
  return <button type="button" class="btn ghost sm" title={label} aria-label={label} onClick={nextTheme}><Icon /></button>;
}

export function App() {
  const v = view.use();
  const busy = loading.use();
  if (!v) return <div class="boot">{busy ? "Loading…" : "Couldn't reach the panel. Reload to try again."}<Toasts /></div>;
  const Page = pages[v.page] || (() => <p>Unknown page.</p>);
  const body = <Page key={v.seq} d={v.data || {}} user={v.user} />;
  return (
    <>
      {busy && <div class="loading-bar" aria-hidden="true" />}
      {!v.user ? <main class="auth">{body}</main> : (
        <div class="shell">
          <aside class="side">
            <a class="brand" href={BASE + "/"}><Logo /><span>Gripen<small>Server panel</small></span></a>
            <nav aria-label="Main">
              {nav.map((n) => typeof n === "string" ? <p class="nav-label">{n}</p> : (
                <a href={BASE + n[0]} class={n[3].includes(v.page) ? "on" : ""} aria-current={n[3].includes(v.page) ? "page" : undefined}>
                  {n[2]()}<span>{n[1]}</span>
                </a>
              ))}
            </nav>
            <div class="side-foot">
              <a class={"me" + (v.page === "account" ? " on" : "")} href={BASE + "/account"} title="Account">
                <span class="avatar" aria-hidden="true">{v.user[0].toUpperCase()}</span><span>{v.user}</span>
              </a>
              <ThemeButton />
              <form method="post" action={BASE + "/logout"}><button class="btn ghost sm" title="Sign out"><I.out /><span class="sr">Sign out</span></button></form>
            </div>
          </aside>
          <main class="main" id="main">{body}</main>
        </div>
      )}
      <Toasts />
    </>
  );
}

