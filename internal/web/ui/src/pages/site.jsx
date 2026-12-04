import { useState } from "preact/hooks";
import { BASE, get, relTime, typeName, when } from "../lib.js";
import { Act, ActForm, Alert, Card, CodeCopy, Ext, GoLive, Log, PageHead, Status, Tabs, Time, useAct, usePoll } from "../ui.jsx";
import { DnsCheck } from "./sitenew.jsx";

const livePort = (s) => (s.slot === "b" ? s.alt_port : s.port);
const hasService = (s) => s.type === "node" || s.type === "python";

export function Site({ d }) {
  const [s, setS] = useState(d.Site);
  const n = s.name;
  const u = `${BASE}/sites/${n}`;
  const svc = hasService(s);
  const facts = [typeName(s.type), s.runtime, svc && "port " + livePort(s), svc && s.zero_downtime && "zero-downtime", s.upstream && "→ " + s.upstream, s.waf && "WAF " + s.waf].filter(Boolean);
  return (
    <>
      <PageHead back={["/", "Overview"]} title={<>{n} <Status s={s.status} /></>} sub={facts.join(" · ")}>
        {svc && <form method="post" action={u + "/restart"}><button class="btn">Restart</button></form>}
      </PageHead>
      <ul class="chips">
        {(s.domains || []).map((x) => <li><Ext href={"https://" + x}>{x}</Ext></li>)}
        {d.Host && <li><Ext href={`https://${d.Host}/${n}/`}>{d.Host}/{n}</Ext></li>}
      </ul>
      <Alert>{d.Error}</Alert>
      <Tabs tabs={[
        ["deploy", "Deployments", () => <Deploy s={s} setS={setS} d={d} u={u} />],
        ["activity", "Activity", () => <Activity u={u} s={s} />],
        svc && ["env", "Environment", () => (
          <Card title="Environment" sub={<>One <code>KEY=value</code> per line. Saving restarts the app{s.zero_downtime && " without downtime"}.</>}>
            <form method="post" action={u + "/env"} class="stack">
              <textarea name="env" rows="8" spellcheck={false} placeholder="DATABASE_URL=…" defaultValue={d.Env} />
              <div><button class="btn primary">Save environment</button></div>
            </form>
          </Card>
        )],
        svc && ["logs", "Logs", () => <Logs u={u} />],
        ["settings", "Settings", () => <Settings s={s} d={d} u={u} />],
        ["danger", "Danger zone", () => (
          <Card danger title="Delete site" sub="Stops the site and permanently deletes its files, releases and settings. This can't be undone.">
            <form method="post" action={u + "/delete"} class="row">
              <input name="confirm" placeholder={`Type ${n} to confirm`} autocomplete="off" spellcheck={false} required pattern={n} aria-label="Confirm site name" />
              <button class="btn danger">Delete {n}</button>
            </form>
          </Card>
        )],
      ]} />
    </>
  );
}

function Deploy({ s, setS, d, u }) {
  const [err, setErr] = useState("");
  const refresh = () => get(u + "/releases").then((r) => { setS(r.Site); setErr(r.Error); }).catch(() => {});
  const swap = (r) => { setS(r.Site); setErr(r.Error); };
  const act = useAct();
  if (s.type === "proxy") return <Card title="Deployments"><p class="muted">This site forwards to <code>{s.upstream}</code>. There's nothing to upload.</p></Card>;
  return (
    <>
      <Card title="Deploy">
        <div class="stack">
          {s.repo && <>
            <ActForm url={u + "/build"} busyText="Cloning and building… this can take a few minutes." done={refresh} button={<button class="btn primary">Build now</button>}>
              <p>Builds <code>{s.branch || "main"}</code> of <code>{s.repo}</code>{s.install_cmd && <>, then runs <code>{s.install_cmd}</code></>}.</p>
              <GoLive />
            </ActForm>
            <p class="muted">Or upload a build:</p>
          </>}
          <ActForm url={u + "/deploy"} files busyText="Deploying…" done={refresh} button={<button class="btn primary">Deploy</button>}>
            <GoLive />
            <label class="drop"><input type="file" name="archive" accept=".tar.gz,.tgz,.zip,application/gzip,application/zip" required />
              <span>A <strong>.tar.gz</strong> or <strong>.zip</strong> of your build{s.install_cmd && <>. Then <code>{s.install_cmd}</code> runs</>}.</span></label>
          </ActForm>
        </div>
      </Card>

      <Card title="Releases">
        <Alert>{err}</Alert>
        {s.schedule && (
          <div class="alert warn row">
            <span>Release <code>{s.schedule.release}</code> goes live at <Time t={s.schedule.at} />.</span>
            <button type="button" class="btn sm" disabled={act.busy} onClick={async () => { const r = await act.post(u + "/schedule/cancel", {}, { confirm: "Cancel the scheduled go-live?" }); r && swap(r); }}>Cancel</button>
          </div>
        )}
        {s.releases?.length ? (
          <>
            <div class="table-wrap"><table class="table">
              <thead><tr><th>Release</th><th>Created</th><th>Source</th><th /></tr></thead>
              <tbody>{s.releases.map((r) => (
                <tr>
                  <td class="mono">{r.id}</td>
                  <td>{relTime(r.id)}</td>
                  <td class="muted">{r.note} <a href={`${u}/releases/${r.id}/log`} target="_blank" rel="noopener">log</a></td>
                  <td class="right">{r.current ? <span class="pill ok">live</span> : (
                    <div class="row">
                      {r.scheduled ? <span class="pill warn">scheduled</span> : r.id > (s.current || "") ? <span class="pill">staged</span> : null}
                      <button type="button" class="btn sm" disabled={act.busy} onClick={async () => { const x = await act.post(u + "/rollback", { release: r.id }, { confirm: `Make release ${r.id} live now?` }); x && swap(x); }}>Make live</button>
                    </div>
                  )}</td>
                </tr>
              ))}</tbody>
            </table></div>
            <p class="hint">The last 5 releases are kept, so you can roll back at any time.</p>
            <details>
              <summary>Schedule a release</summary>
              <form method="post" action={u + "/schedule"} class="row">
                <select name="release" aria-label="Release">{s.releases.filter((r) => !r.current).map((r) => <option value={r.id}>{r.id}{r.note && " · " + r.note}</option>)}</select>
                <GoLiveAt />
                <button class="btn">Schedule go-live</button>
              </form>
            </details>
          </>
        ) : <p class="muted">No releases yet.</p>}
      </Card>

      {s.repo && <Card title="Git">
        <div class="stack">
          {s.deploy_key && (
            <details>
              <summary>Deploy key (for private repositories)</summary>
              <div class="stack">
                <p class="muted">Add this as a read-only deploy key in your repository settings.</p>
                <CodeCopy text={s.deploy_key} />
              </div>
            </details>
          )}
          <details>
            <summary>Deploy on push (GitHub webhook){s.auto_deploy && " · on"}</summary>
            <div class="stack">
              <p class="muted">In your repository's webhook settings, add the URL and secret below for <em>push</em> events with content type <code>application/json</code>. Then turn on <em>Deploy on push</em> in this site's settings.</p>
              <p class="hint">{d.Hook ? "A webhook secret exists." : "No webhook secret yet."}</p>
              <Act url={u + "/hook"} cls="btn sm" label={d.Hook ? "New secret" : "Create webhook secret"} confirm={d.Hook && "This replaces the current secret; update it on GitHub too. Continue?"} show={HookOut} />
            </div>
          </details>
        </div>
      </Card>}

      <Card title="Deploy from your computer or CI" sub={<>Deploy with the <code>gripen</code> command-line tool. A deploy token only works for this site.</>}>
        <div class="stack">
          <p class="hint">{d.Token ? `A token exists (created ${when(d.Token.Created)}).` : "No token yet."}</p>
          <Act url={u + "/token"} cls="btn sm" label={d.Token ? "Replace token" : "Create deploy token"} confirm={d.Token && "This revokes the existing token. Continue?"} show={TokenOut} />
        </div>
      </Card>
    </>
  );
}

// GoLiveAt is a required local-time picker that posts UTC as "at".
function GoLiveAt() {
  const [at, setAt] = useState("");
  return <>
    <input type="datetime-local" required aria-label="Go-live time (your local time)" onInput={(e) => { const t = new Date(e.target.value); setAt(isNaN(t) ? "" : t.toISOString()); }} />
    <input type="hidden" name="at" value={at} />
  </>;
}

function HookOut({ r }) {
  if (r.Err) return <Alert>{r.Err}</Alert>;
  return <div class="stack">
    <div class="alert warn">Copy the secret now; it isn't shown again.</div>
    <p class="hint">Payload URL</p><CodeCopy text={r.URL} />
    <p class="hint">Secret</p><CodeCopy text={r.Secret} />
  </div>;
}

function TokenOut({ r }) {
  if (r.Err) return <Alert>{r.Err}</Alert>;
  const pin = r.Pin ? ` --pin ${r.Pin}` : "";
  return <div class="stack">
    <div class="alert warn">Copy the token now. It is shown only once, and any older token for this site has been revoked.</div>
    <CodeCopy text={r.Token} />
    <p class="hint">macOS / Linux:</p>
    <CodeCopy text={`GRIPEN_TOKEN=${r.Token} gripen deploy --url ${r.URL} --site ${r.Site}${pin} ./dist`} />
    <p class="hint">Windows PowerShell:</p>
    <CodeCopy text={`$env:GRIPEN_TOKEN="${r.Token}"; gripen deploy --url ${r.URL} --site ${r.Site}${pin} .\\dist`} />
  </div>;
}

function Activity({ u, s }) {
  const live = usePoll(u + "/activity", 10000, s);
  const ev = [...(live?.events || [])].reverse();
  return (
    <Card title="Activity" sub="Deploys, builds and releases for this site.">
      {ev.length ? <ul class="events">{ev.map((e) => <li class={e.ok ? "ok" : "bad"}><Time t={e.at} /><span>{e.msg}</span></li>)}</ul> : <p class="muted">Nothing yet.</p>}
    </Card>
  );
}

function Logs({ u }) {
  const text = usePoll(u + "/logs", 5000, "Loading…");
  return <Card title="Logs" sub="Latest output from your app. Updates live."><Log text={text} /></Card>;
}

function Settings({ s, d, u }) {
  const svc = hasService(s);
  return (
    <Card title="Settings">
      <form method="post" action={u + "/settings"} class="stack">
        <label class="field"><span>Domains <em class="opt">optional</em></span>
          <textarea name="domains" rows="2" spellcheck={false} defaultValue={(s.domains || []).join("\n")} /></label>
        <DnsCheck />
        {svc ? <>
          <div class="grid2">
            <label class="field"><span>Runtime</span>
              <select name="runtime">
                {(d.Runtimes || []).filter((r) => (r.name === "python3") === (s.type === "python")).map((r) => <option value={r.name} selected={r.name === s.runtime}>{r.name}{r.version && ` (${r.version})`}</option>)}
              </select></label>
            <label class="field"><span>Memory limit (MB)</span>
              <input name="memory_mb" type="number" min="32" max="16384" step="16" defaultValue={s.memory_mb} /></label>
          </div>
          <label class="field"><span>Start command</span><input name="start_cmd" class="mono" defaultValue={s.start_cmd} spellcheck={false} /></label>
          <label class="field"><span>Install / build command</span><input name="install_cmd" class="mono" defaultValue={s.install_cmd} spellcheck={false} /></label>
          <label class="check"><input type="checkbox" name="zero_downtime" defaultChecked={s.zero_downtime} />
            <span><strong>Zero-downtime deploys</strong><br /><small class="muted">The new release starts next to the old one and takes traffic once healthy. No requests are dropped during a deploy.</small></span></label>
          <label class="field"><span>Health check path <em class="opt">optional</em></span>
            <input name="health_path" class="mono" defaultValue={s.health_path} spellcheck={false} placeholder="/healthz" />
            <small>Must answer below 400 before traffic switches. Empty: the port accepting connections is enough.</small></label>
        </> : s.type === "static" ? <>
          <input type="hidden" name="memory_mb" value={s.memory_mb} />
          <label class="field"><span>Public folder</span><input name="public_dir" defaultValue={s.public_dir} spellcheck={false} placeholder="dist" /></label>
          <label class="field"><span>Install / build command</span><input name="install_cmd" class="mono" defaultValue={s.install_cmd} spellcheck={false} /></label>
          <label class="check"><input type="checkbox" name="spa" defaultChecked={s.spa} /><span>Single-page app (serve index.html for unknown paths)</span></label>
        </> : <>
          <input type="hidden" name="memory_mb" value={s.memory_mb} />
          <label class="field"><span>Forward to</span><input name="upstream" class="mono" defaultValue={s.upstream} spellcheck={false} /></label>
        </>}
        {s.type !== "proxy" && <>
          <div class="grid2">
            <label class="field"><span>Git repository <em class="opt">optional</em></span>
              <input name="repo" class="mono" defaultValue={s.repo} spellcheck={false} placeholder="https://github.com/you/app.git" /></label>
            <label class="field"><span>Branch</span><input name="branch" class="mono" defaultValue={s.branch} spellcheck={false} placeholder="main" /></label>
          </div>
          <label class="field"><span>Deploy on push</span>
            <select name="auto_deploy">
              <option value="" selected={!s.auto_deploy}>Off</option>
              <option value="live" selected={s.auto_deploy === "live"}>Build and go live</option>
              <option value="stage" selected={s.auto_deploy === "stage"}>Build and stage (go live by hand or on a schedule)</option>
            </select></label>
        </>}
        <label class="field"><span>Web application firewall</span>
          <select name="waf">
            <option value="" selected={!s.waf}>Off</option>
            <option value="detect" selected={s.waf === "detect"}>Detect only (log, don't block)</option>
            <option value="block" selected={s.waf === "block"}>Block attacks</option>
          </select>
          <small>Install it under <a href={BASE + "/security"}>Security</a> first. Start with detect-only to check for false positives.</small></label>
        <div><button class="btn primary">Save settings</button></div>
      </form>
    </Card>
  );
}
