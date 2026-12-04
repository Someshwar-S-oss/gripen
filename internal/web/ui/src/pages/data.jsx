import { useState } from "preact/hooks";
import { BASE, get, size, toast } from "../lib.js";
import { reload } from "../router.js";
import { Act, ActForm, Alert, Card, CodeCopy, Grid, PageHead, Time } from "../ui.jsx";

const pill = (cls, text) => <span class={"pill " + cls}>{text}</span>;
const engName = (e) => ({ mariadb: "MariaDB", postgresql: "PostgreSQL", sqlite: "SQLite" })[e] || e;

// fileSite mirrors driveFile.Site: NAME-YYYYMMDD-HHMMSS.gpbk -> NAME.
function fileSite(name) {
  const i = name.replace(/\.gpbk$/, "").lastIndexOf("-");
  return i < 16 ? "" : name.slice(0, i - 9);
}

export function Backups({ d }) {
  const c = d.Cfg || {};
  const files = d.Files || [];
  return (
    <>
      <PageHead eyebrow="Data" title="Backups" sub="Daily encrypted backups of each site's files, settings and databases to Google Drive.">
        {d.Connected && <Act url={BASE + "/backups/run"} cls="btn primary" label="Back up now" />}
      </PageHead>
      <Alert>{d.Error}</Alert>
      {c.last_err && <Alert>Last backup failed: {c.last_err}</Alert>}

      <Card title={<>Google Drive {d.Connected ? pill("ok", "connected") : pill("", "not connected")}</>}
        sub={<>{c.last_run && new Date(c.last_run).getFullYear() > 2000 && <>Last run <Time t={c.last_run} />. </>}Runs daily at {String(c.hour || 0).padStart(2, "0")}:00 UTC and keeps the newest {c.keep || 7} per site.</>}>
        <form method="post" action={BASE + "/backups/settings"} class="stack">
          <div class="grid2">
            <label class="field"><span>OAuth client ID</span><input name="client_id" defaultValue={c.client_id} placeholder="…apps.googleusercontent.com" /></label>
            <label class="field"><span>Client secret</span><input name="client_secret" type="password" autocomplete="off" placeholder={d.HasSecret ? "saved, leave blank to keep" : ""} /></label>
            <label class="field"><span>Daily at (UTC hour)</span><input name="hour" type="number" min="0" max="23" defaultValue={c.hour || 0} /></label>
            <label class="field"><span>Keep per site</span><input name="keep" type="number" min="1" max="90" defaultValue={c.keep || 7} /></label>
          </div>
          <details><summary>How to get a client ID (2 minutes, once)</summary><div>
            <p>In <a href="https://console.cloud.google.com/apis/credentials" target="_blank" rel="noopener noreferrer">Google Cloud Console → Credentials</a>: enable the Google Drive API, then Create credentials → OAuth client ID → Application type <strong>TVs and Limited Input devices</strong>. Copy the ID and secret here.</p>
            <p class="hint">Gripen asks only for the <code>drive.file</code> scope: it can see the files it uploads and nothing else in your Drive.</p>
          </div></details>
          <div class="row">
            <button class="btn">Save</button>
            {c.client_id && d.Connected && <button class="btn ghost" formAction={BASE + "/backups/disconnect"} data-confirm="Disconnect Google Drive? Scheduled backups stop.">Disconnect</button>}
          </div>
        </form>
        {c.client_id && !d.Connected && <Act url={BASE + "/backups/connect"} cls="btn primary" label="Connect Google Drive" show={DeviceCode} />}
      </Card>

      <Card title="Encryption key" sub="Backups are encrypted before they leave this server. Keep a copy of the key somewhere safe: you need it to restore on another server.">
        <ActForm url={BASE + "/backups/key"} cls="row" show={({ r }) => typeof r === "string" ? (
          <div class="alert warn stack">
            <span>Save this key in a password manager. Without it, backups can't be restored.</span>
            <CodeCopy text={r} />
          </div>) : <Alert>{r.Err}</Alert>}
          button={<button class="btn">Show key</button>}>
          <input name="password" type="password" autocomplete="current-password" placeholder="Your panel password" aria-label="Panel password" required />
        </ActForm>
      </Card>

      <Card title="Sites" sub={<>Download a backup or restore one from Drive or a file.</>}>
        <div class="stack">
          {(d.Sites || []).map((s) => {
            const mine = files.filter((f) => fileSite(f.name) === s.name);
            return (
              <details>
                <summary>{s.name}</summary>
                <div class="stack">
                  <div class="row"><a class="btn sm" href={`${BASE}/sites/${s.name}/backup/download`} download>Download backup</a></div>
                  <ActForm url={`${BASE}/sites/${s.name}/restore`} files busyText="Restoring…" confirm={`Restore ${s.name}? Its shared files and environment are replaced.`} button={<button class="btn">Restore</button>}>
                    {mine.length > 0 && <label class="field"><span>From Google Drive</span><select name="drive_id"><option value="">—</option>
                      {mine.map((f) => <option value={f.id}>{f.name}</option>)}</select></label>}
                    <label class="check"><input type="checkbox" name="db" /><span>Also restore databases (replaces their current contents)</span></label>
                    <label class="check"><input type="checkbox" name="live" /><span>Make the restored release live right away (otherwise it's staged)</span></label>
                    <label class="field"><span>Or upload a backup</span><input type="file" name="file" accept=".gpbk,.gz,.tgz" /></label>
                  </ActForm>
                </div>
              </details>
            );
          })}
          {!d.Sites?.length && <p class="muted">No sites yet.</p>}
        </div>
      </Card>
    </>
  );
}

function DeviceCode({ r }) {
  if (r.Err) return <Alert>{r.Err}</Alert>;
  return (
    <div class="alert ok stack">
      <span>Open <a href={r.URL} target="_blank" rel="noopener noreferrer">{r.URL}</a>, sign in with the Google account to back up to, and enter:</span>
      <CodeCopy text={r.Code} big />
      <span class="hint">Gripen can only see the files it creates. <a href="#" onClick={(e) => { e.preventDefault(); reload(); }}>Reload</a> after approving.</span>
    </div>
  );
}

export function Databases({ d }) {
  const st = d.St || {};
  const eng = st.engines || {};
  const sites = d.Sites || [];
  const running = ["mariadb", "postgresql"].filter((e) => eng[e] === "running");
  const engine = (e, note) => {
    const v = eng[e];
    return (
      <tr>
        <td><strong>{engName(e)}</strong><br /><small class="muted">{note}</small></td>
        <td>{v === "running" ? pill("ok", "running") : v ? pill("", "stopped") : pill("", "not installed")}</td>
        <td class="right">{!v ? <Act url={`${BASE}/databases/install/${e}`} cls="btn sm" label="Install" busyText="Installing (a minute or two)…" done={(r) => r.OK && setTimeout(reload, 1000)} />
          : v === "running" ? <form method="post" action={`${BASE}/engines/${e}/stop`} data-confirm={`Stop ${engName(e)}? Sites using it lose their database until it's started again.`}><button class="btn sm">Stop</button></form>
          : <form method="post" action={`${BASE}/engines/${e}/start`}><button class="btn sm primary">Start</button></form>}</td>
      </tr>
    );
  };
  return (
    <>
      <PageHead title="Databases" eyebrow="Data" sub="Create databases for your sites and browse their data. Each database has its own user and is only reachable from this server." />
      <Alert>{d.Error}</Alert>

      <Card title="Engines">
        <div class="table-wrap"><table class="table"><tbody>
          {engine("mariadb", "MySQL-compatible relational database.")}
          {engine("postgresql", "Advanced open-source relational database.")}
          <tr>
            <td><strong>SQLite</strong><br /><small class="muted">File-based databases inside your sites.</small></td>
            <td>{st.sqlite ? pill("ok", "ready") : pill("", "sqlite3 not installed")}</td>
            <td class="right">{!st.sqlite && <Act url={BASE + "/databases/install/sqlite"} cls="btn sm" label="Install" busyText="Installing…" done={(r) => r.OK && setTimeout(reload, 1000)} />}</td>
          </tr>
        </tbody></table></div>
        <p class="hint">Engines stay off until you start them. Running engines start again after a reboot.</p>
      </Card>

      {(running.length > 0 || st.databases?.length > 0) && (
        <Card title="Databases">
          <div class="stack">
            {st.databases?.length ? (
              <div class="table-wrap"><table class="table">
                <thead><tr><th>Name</th><th>Engine</th><th>Site</th><th>Size</th></tr></thead>
                <tbody>{st.databases.map((x) => (
                  <tr>
                    <td><a class="site-link" href={`${BASE}/databases/${x.engine}/${x.name}`}>{x.name}</a></td>
                    <td><span class="badge">{engName(x.engine)}</span></td>
                    <td>{x.site ? <a href={`${BASE}/sites/${x.site}`}>{x.site}</a> : <span class="muted">—</span>}</td>
                    <td class="muted">{size(x.size)}</td>
                  </tr>
                ))}</tbody>
              </table></div>
            ) : <p class="muted">None yet.</p>}
            {running.length > 0 ? (
              <form method="post" action={BASE + "/databases"} class="stack">
                <p class="section-label">New database</p>
                <div class="grid2">
                  <label class="field"><span>Engine</span><select name="engine">{running.map((e) => <option value={e}>{engName(e)}</option>)}</select></label>
                  <label class="field"><span>Name</span><input name="name" required pattern="[a-z][a-z0-9_]{0,30}" placeholder="shop" /><small>Lowercase letters, digits and _. Also the user name.</small></label>
                  <label class="field"><span>For site</span><select name="site"><option value="">none</option>{sites.map((s) => <option>{s.name}</option>)}</select>
                    <small>Adds <code>DATABASE_URL</code> to the site's environment.</small></label>
                </div>
                <div class="row"><button class="btn primary">Create database</button></div>
              </form>
            ) : <p class="hint">Start an engine above to create or browse databases.</p>}
          </div>
        </Card>
      )}

      {st.sqlite && sites.length > 0 && <SQLiteFinder sites={sites} />}
    </>
  );
}

function SQLiteFinder({ sites }) {
  const [r, setR] = useState(null);
  async function pick(e) {
    const site = e.target.value;
    if (!site) return setR(null);
    try { setR(await get(`${BASE}/databases/sqlite-files?site=${encodeURIComponent(site)}`)); } catch (x) { toast(x.message, "bad"); }
  }
  return (
    <Card title="SQLite files" sub={<>Pick a site to find its <code>.db</code>, <code>.sqlite</code> and <code>.sqlite3</code> files.</>}>
      <div class="stack">
        <select onChange={pick} aria-label="Site"><option value="">Choose a site…</option>{sites.map((s) => <option>{s.name}</option>)}</select>
        {r && (r.Err ? <Alert>{r.Err}</Alert> : r.Files?.length ? (
          <ul class="plain-list">{r.Files.map((f) => <li><a href={`${BASE}/databases/sqlite/${r.Site}?path=${encodeURIComponent(f)}`}><code>{f}</code></a></li>)}</ul>
        ) : <p class="muted">No SQLite files found in {r.Site}.</p>)}
      </div>
    </Card>
  );
}

export function DbBrowse({ d }) {
  const t = d.T || {};
  const base = `${BASE}/databases/${t.Engine}/${t.Name}`;
  const link = (table, page = 0) => {
    const q = new URLSearchParams({ table });
    if (t.Engine === "sqlite") q.set("path", t.Path);
    if (page > 0) q.set("page", page);
    return base + "?" + q;
  };
  const pathQ = t.Engine === "sqlite" ? "?path=" + encodeURIComponent(t.Path) : "";
  const rows = d.Rows?.rows || [];
  return (
    <>
      <PageHead back={["/databases", "Databases"]} title={<>{t.Engine === "sqlite" ? `${t.Name}: ${t.Path}` : t.Name} <span class="badge">{engName(t.Engine)}</span></>}>
        <a class="btn" href={base + "/export" + pathQ} download>Export .sql</a>
      </PageHead>
      <Alert>{d.Error}</Alert>
      <div class="db-layout">
        <nav class="card db-tables" aria-label="Tables">
          <p class="section-label">Tables</p>
          {(d.Tables || []).map((x) => <a href={link(x.Name)} class={x.Name === d.Table ? "on" : ""}><span>{x.Name}</span>{x.Rows && <small>~{x.Rows}</small>}</a>)}
          {!d.Tables?.length && <p class="muted">No tables.</p>}
        </nav>
        <div class="stack">
          {d.Table && (
            <section class="card">
              <div class="card-h"><h2>{d.Table}</h2>
                <div class="row">
                  {d.Page > 0 && <a class="btn sm" href={link(d.Table, d.Page - 1)}>← Prev</a>}
                  <span class="muted">rows {d.Page * 50 + 1}–{d.Page * 50 + rows.length}</span>
                  {d.Next && <a class="btn sm" href={link(d.Table, d.Page + 1)}>Next →</a>}
                </div>
              </div>
              {d.Rows?.columns?.length ? <Grid r={d.Rows} /> : <p class="muted">Empty.</p>}
              {d.Cols?.columns && <details><summary>Structure</summary><div><Grid r={d.Cols} /></div></details>}
            </section>
          )}
          <Card title="SQL" sub={<>Queries run as this database's own user. Results show the first 500 rows.</>}>
            <ActForm url={base + "/query"} busyText="Running…" button={<button class="btn primary">Run</button>} show={QueryOut}>
              {t.Engine === "sqlite" && <input type="hidden" name="path" value={t.Path} />}
              <textarea name="sql" rows="5" spellcheck={false} class="mono" placeholder={`SELECT * FROM ${d.Table || "…"} LIMIT 10`} required
                onKeyDown={(e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); e.target.form.requestSubmit(); } }} />
              <p class="hint">Ctrl+Enter runs the query.</p>
            </ActForm>
          </Card>
          {t.Engine !== "sqlite" && <>
            <Card title="Import">
              <ActForm url={base + "/import"} files cls="row" busyText="Importing…" button={<button class="btn">Import .sql</button>}>
                <input type="file" name="file" accept=".sql" required aria-label="SQL file" />
              </ActForm>
            </Card>
            <Card danger title="Delete database" sub="Drops the database and its user. This can't be undone; export first.">
              <form method="post" action={base + "/delete"} class="row">
                <input name="confirm" placeholder={`Type ${t.Name} to confirm`} autocomplete="off" aria-label="Confirm database name" required pattern={t.Name} />
                <button class="btn danger">Delete</button>
              </form>
            </Card>
          </>}
        </div>
      </div>
    </>
  );
}

function QueryOut({ r }) {
  if (r.Err) return <Alert>{r.Err}</Alert>;
  const q = r.R;
  if (!q) return null;
  const n = q.rows?.length || 0;
  return (
    <div class="stack">
      <p class="hint">{Array.isArray(q.columns) ? `${n} row${n === 1 ? "" : "s"}${q.truncated ? " (first 500 shown)" : ""}` : `${q.affected} row${q.affected === 1 ? "" : "s"} affected`} · {r.Took}</p>
      {q.columns?.length > 0 && <Grid r={q} />}
    </div>
  );
}
