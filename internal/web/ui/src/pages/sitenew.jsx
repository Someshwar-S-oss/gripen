import { useState } from "preact/hooks";
import { BASE, get, toast } from "../lib.js";
import { Alert, I, PageHead } from "../ui.jsx";

// DNS shows whether each domain already points at this server.
export function DnsCheck({ name = "domains" }) {
  const [rows, setRows] = useState(null);
  const [busy, setBusy] = useState(false);
  async function check(e) {
    const v = e.currentTarget.form.elements[name].value;
    setBusy(true);
    try { setRows((await get(BASE + "/dns-check?domains=" + encodeURIComponent(v))) || []); } catch (x) { toast(x.message, "bad"); } finally { setBusy(false); }
  }
  return (
    <>
      <div class="row">
        <button type="button" class="btn sm" onClick={check} disabled={busy}>Check DNS</button>
        {busy && <span class="busy">Looking up…</span>}
      </div>
      <div aria-live="polite">
        {rows && (rows.length ? rows.map((r) => <div class={"dns " + r.State}><span class="dot" /><span><strong>{r.Domain}</strong> — {r.Msg}</span></div>)
          : <div class="dns"><span class="muted">Enter a domain first.</span></div>)}
      </div>
    </>
  );
}

const Step = ({ cls = "", title, children }) => (
  <section class={"step " + cls}>
    <div class="step-n" aria-hidden="true" />
    <div class="step-b"><h2>{title}</h2>{children}</div>
  </section>
);

const types = [
  ["node", "Node.js", "Express, Fastify, Nest, Next.js standalone", I.node],
  ["python", "Python", "FastAPI, Django, Flask behind gunicorn or uvicorn", I.python],
  ["static", "Static site", "React, Vue, Svelte, Astro builds or plain HTML", I.static],
  ["proxy", "Reverse proxy", "Send a domain to something already listening on a port", I.proxy],
];

export function SiteNew({ d }) {
  const f = d.Form || {};
  const rts = d.Runtimes || [];
  return (
    <>
      <PageHead back={["/", "Overview"]} title="New site" sub="Pick what you're deploying, give it an address, and upload your code. HTTPS is set up for you." />
      <Alert>{d.Error}</Alert>
      <form class="wizard" method="post" action={BASE + "/sites"} enctype="multipart/form-data">
        <Step title="What are you deploying?">
          <div class="types" role="radiogroup" aria-label="Site type">
            {types.map(([v, name, sub, Icon]) => (
              <label class="type"><input type="radio" name="type" value={v} required defaultChecked={f.type === v} />
                <span class="type-i"><Icon /></span><strong>{name}</strong><small>{sub}</small></label>
            ))}
          </div>
        </Step>

        <Step title="Name and domain">
          <div class="grid2">
            <label class="field"><span>Site name</span>
              <input name="name" defaultValue={f.name} required pattern="[a-z][a-z0-9\-]{0,23}" maxlength="24" autocapitalize="none" spellcheck={false} placeholder="my-api" />
              <small>Lowercase letters, digits and dashes.</small></label>
            <label class="field"><span>Domains <em class="opt">optional</em></span>
              <textarea name="domains" rows="2" spellcheck={false} placeholder={"api.example.com\nwww.example.com"} defaultValue={f.domains} />
              <small>One per line. Point each domain's DNS to this server.</small></label>
          </div>
          <DnsCheck />
        </Step>

        <Step cls="for-app" title="Runtime and commands">
          {!rts.length && <div class="alert warn">No runtimes installed yet. <a href={BASE + "/runtimes"}>Install Node.js or Python</a>, then come back.</div>}
          <div class="grid2">
            <label class="field"><span>Runtime</span>
              <select name="runtime">
                {rts.map((r) => <option value={r.name} selected={f.runtime === r.name}>{r.name}{r.version && ` (${r.version})`}</option>)}
              </select></label>
            <label class="field"><span>Memory limit (MB)</span>
              <input name="memory_mb" type="number" min="32" max="16384" step="16" defaultValue={f.memory_mb} placeholder="256" />
              <small>The app is restarted if it uses more than this.</small></label>
          </div>
          <label class="field"><span>Start command</span>
            <input name="start_cmd" defaultValue={f.start_cmd} spellcheck={false} class="mono" placeholder="node server.js" />
            <small>Your app should listen on the port in <code>$PORT</code>.</small></label>
          <label class="field"><span>Install command <em class="opt">optional</em></span>
            <input name="install_cmd" defaultValue={f.install_cmd} spellcheck={false} class="mono" placeholder="npm ci --omit=dev" />
            <small>Runs before each release goes live, for example <code>npm ci &amp;&amp; npm run build</code>.</small></label>
          <label class="check"><input type="checkbox" name="zero_downtime" defaultChecked={f.zero_downtime === "on"} />
            <span><strong>Zero-downtime deploys</strong><br /><small class="muted">The new release takes over only once it's healthy, so no requests are dropped.</small></span></label>
          <label class="field"><span>Health check path <em class="opt">optional</em></span>
            <input name="health_path" defaultValue={f.health_path} spellcheck={false} class="mono" placeholder="/healthz" />
            <small>Must answer below 400 before traffic switches. Empty: the port accepting connections is enough.</small></label>
        </Step>

        <Step cls="for-static" title="Static files">
          <label class="field"><span>Public folder <em class="opt">optional</em></span>
            <input name="public_dir" defaultValue={f.public_dir} spellcheck={false} placeholder="dist" />
            <small>Folder inside your upload that holds <code>index.html</code>. Leave empty if it's at the top.</small></label>
          <label class="check"><input type="checkbox" name="spa" defaultChecked={f.spa === "on"} />
            <span><strong>Single-page app</strong><br /><small class="muted">Serve index.html for unknown paths so client-side routing works.</small></span></label>
        </Step>

        <Step cls="for-proxy" title="Upstream">
          <label class="field"><span>Forward to</span>
            <input name="upstream" defaultValue={f.upstream} spellcheck={false} class="mono" placeholder="127.0.0.1:8080" />
            <small>The address of a service already running on this server.</small></label>
        </Step>

        <Step cls="for-app" title="Environment variables">
          <p class="muted">Kept private on the server. <code>PORT</code> and <code>HOST</code> are set for you.</p>
          <textarea name="env" rows="4" spellcheck={false} placeholder={"DATABASE_URL=postgres://…\nSECRET_KEY=…"} defaultValue={f.env} />
        </Step>

        <Step cls="for-files" title="Source">
          <div class="row" role="radiogroup" aria-label="Source">
            <label class="check"><input type="radio" name="source" value="upload" defaultChecked={f.source !== "git"} /><span>Upload builds</span></label>
            <label class="check"><input type="radio" name="source" value="git" defaultChecked={f.source === "git"} /><span>Git repository</span></label>
          </div>
          <div class="src-upload stack">
            <p class="muted">Optional. You can also deploy later.</p>
            <label class="drop"><input type="file" name="archive" accept=".tar.gz,.tgz,.zip,application/gzip,application/zip" /><span>A .tar.gz or .zip of your build.</span></label>
          </div>
          <div class="src-git stack">
            <div class="grid2">
              <label class="field"><span>Repository URL</span>
                <input name="repo" defaultValue={f.repo} spellcheck={false} class="mono" placeholder="https://github.com/you/app.git" />
                <small>For a private repository, use the SSH URL and add the site's deploy key.</small></label>
              <label class="field"><span>Branch</span>
                <input name="branch" defaultValue={f.branch} spellcheck={false} class="mono" placeholder="main" /></label>
            </div>
            <label class="field"><span>Deploy on push</span>
              <select name="auto_deploy">
                <option value="">Off — build from the panel or CLI</option>
                <option value="live" selected={f.auto_deploy === "live"}>Build and go live (needs a GitHub webhook)</option>
                <option value="stage" selected={f.auto_deploy === "stage"}>Build and stage, go live by hand or on a schedule</option>
              </select></label>
          </div>
        </Step>

        <div class="wizard-foot">
          <button class="btn primary lg">Create site</button>
          <span class="muted">You can change everything later.</span>
        </div>
      </form>
    </>
  );
}
