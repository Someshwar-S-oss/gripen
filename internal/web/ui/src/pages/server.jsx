import { useState } from "preact/hooks";
import { BASE } from "../lib.js";
import { reload } from "../router.js";
import { Act, Alert, Card, CodeCopy, I, PageHead, Time } from "../ui.jsx";

const pill = (cls, text) => <span class={"pill " + cls}>{text}</span>;

export function Runtimes({ d }) {
  return (
    <>
      <PageHead eyebrow="Server" title="Runtimes" sub="Language runtimes your sites can use. Each is shared by every site on this server." />
      <Alert>{d.Error}</Alert>
      <Card>
        <div class="table-wrap"><table class="table">
          <thead><tr><th>Runtime</th><th>Version</th><th>Status</th><th /></tr></thead>
          <tbody>{(d.Runtimes || []).map((r) => (
            <tr>
              <td><span class="cell-icon"><span class="type-i">{r.name === "python3" ? <I.python /> : <I.node />}</span><strong>{r.name}</strong></span></td>
              <td class="mono">{r.version || <span class="muted">—</span>}</td>
              <td>{r.installed ? pill("ok", "installed") : pill("", "not installed")}</td>
              <td class="right"><Act url={`${BASE}/runtimes/${r.name}`} cls="btn sm" busyText="Installing…"
                label={r.installed ? (r.name === "python3" ? "Reinstall" : "Update to latest") : "Install"} done={(x) => x.OK && setTimeout(reload, 1500)} /></td>
            </tr>
          ))}</tbody>
        </table></div>
      </Card>
    </>
  );
}

export function Account({ d }) {
  return (
    <>
      <PageHead eyebrow="You" title="Account" />
      <Alert>{d.Error}</Alert>
      <Card title="Change password" sub="Other signed-in browsers will be signed out.">
        <form method="post" action={BASE + "/account/password"} class="stack">
          <label class="field"><span>Current password</span><input name="current" type="password" autocomplete="current-password" required /></label>
          <div class="grid2">
            <label class="field"><span>New password</span><input name="password" type="password" autocomplete="new-password" minlength="12" maxlength="72" required /></label>
            <label class="field"><span>Confirm new password</span><input name="confirm" type="password" autocomplete="new-password" minlength="12" maxlength="72" required /></label>
          </div>
          <label class="field"><span>Authenticator code</span><input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" required /></label>
          <div><button class="btn primary">Change password</button></div>
        </form>
      </Card>
      {d.Pin && <Card title="Direct-port certificate" sub="The fingerprint of the self-signed certificate used on port 2610. Compare it with the one shown during install.">
        <CodeCopy text={d.Pin} />
      </Card>}
      <Card title="Lost your authenticator?" sub={<>Run <code>sudo gripen admin-reset</code> on the server to get a new setup link. Your sites keep running.</>} />
    </>
  );
}

export function Security({ d }) {
  const x = d.Sec || {};
  const fw = d.FW || {};
  const [rows, setRows] = useState(() => [...(fw.rules || []), {}, {}]);
  return (
    <>
      <PageHead eyebrow="Server" title="Security" sub="Protect this server and the sites on it." />
      <Alert>{d.Error}</Alert>

      <Card title={<>fail2ban {x.fail2ban === "running" ? pill("ok", "running") : x.fail2ban ? pill("warn", x.fail2ban) : pill("", "not installed")}</>}
        sub="Blocks addresses that keep failing to sign in over SSH or to this panel.">
        <div class="stack">
          {(x.jails || []).map((j) => (
            <div>
              <h3>{j.name} <span class="muted">· {(j.banned || []).length} banned</span></h3>
              {j.banned?.length > 0 && <div class="table-wrap"><table class="table"><tbody>
                {j.banned.map((ip) => <tr><td class="mono">{ip}</td><td class="right">
                  <form method="post" action={BASE + "/security/unban"}><input type="hidden" name="ip" value={ip} /><button class="btn sm">Unban</button></form></td></tr>)}
              </tbody></table></div>}
            </div>
          ))}
          <Act url={BASE + "/security/install/fail2ban"} cls={"btn" + (x.fail2ban ? "" : " primary")} busyText="Installing…"
            label={x.fail2ban ? "Reapply configuration" : "Install fail2ban"} done={(r) => r.OK && setTimeout(reload, 1500)} />
        </div>
      </Card>

      <Card title={<>Web application firewall {x.waf ? pill("ok", "installed") : pill("", "not installed")}</>}
        sub="Filters common attacks such as SQL injection and cross-site scripting using the OWASP Core Rule Set. Turn it on per site in the site's settings.">
        <div class="stack">
          <p class="hint">Installing replaces Caddy {x.caddy} with the official caddyserver.com build that includes the coraza-caddy module (about 50 MB download; Caddy restarts once). apt upgrades won't overwrite it. Each site with the WAF on costs roughly 30–50 MB of Caddy memory, so enable it where it matters on a 1 GB server.</p>
          {!x.waf && <Act url={BASE + "/security/install/waf"} cls="btn primary" busyText="Installing…" label="Install WAF" done={(r) => r.OK && setTimeout(reload, 1500)} />}
        </div>
      </Card>

      <Card id="firewall" title={<>Firewall {fw.enabled && fw.active ? pill("ok", "on") : fw.enabled ? pill("bad", "enabled but not loaded") : pill("", "off")}</>}
        sub="Blocks incoming connections except the ports you open here.">
        <div class="stack">
          {fw.pending && (
            <div class="alert warn row">
              <span><strong>Unconfirmed change.</strong> If you can still reach this page, confirm it. Otherwise it reverts by itself at <Time t={fw.pending} />.</span>
              <form method="post" action={BASE + "/security/firewall/confirm"}><button class="btn primary sm">Keep these rules</button></form>
            </div>
          )}
          {fw.ufw && <div class="alert warn">ufw is also active. Both firewalls apply, so a port must be open in both. Consider <code>ufw disable</code> and managing everything here.</div>}
          <div>
            <p class="section-label">Always open, can't be removed</p>
            <p>{(fw.locked || []).map((p, i) => <>{i > 0 && " · "}<code>{p}</code></>)}</p>
            <p class="hint">SSH and web traffic always stay open, so you can't lock yourself out.</p>
          </div>
          <form method="post" action={BASE + "/security/firewall"} class="stack" data-confirm="Apply these firewall rules? You'll have 2 minutes to confirm them.">
            <label class="check"><input type="checkbox" name="enabled" defaultChecked={fw.enabled} /><span><strong>Turn on the firewall</strong><br /><small class="hint">After applying you have 2 minutes to confirm from this page; if you can't, it rolls back.</small></span></label>
            <p class="section-label">Extra open ports</p>
            <div class="table-wrap"><table class="table rules">
              <thead><tr><th>Port or range</th><th>Protocol</th><th>From (IP or CIDR, blank = anyone)</th><th>Note</th></tr></thead>
              <tbody>{rows.map((r) => (
                <tr>
                  <td><input name="port" defaultValue={r.port} placeholder="8080" inputmode="numeric" pattern="[0-9]{1,5}(-[0-9]{1,5})?" aria-label="Port" /></td>
                  <td><select name="proto" aria-label="Protocol"><option>tcp</option><option selected={r.proto === "udp"}>udp</option></select></td>
                  <td><input name="from" defaultValue={r.from} placeholder="anyone" aria-label="Allowed source" /></td>
                  <td><input name="note" defaultValue={r.note} maxlength="60" aria-label="Note" /></td>
                </tr>
              ))}</tbody>
            </table></div>
            <p class="hint">Clear a port to remove its rule.</p>
            <div class="row">
              <button class="btn primary">Apply firewall</button>
              <button type="button" class="btn ghost" onClick={() => setRows([...rows, {}])}>Add a row</button>
            </div>
          </form>
        </div>
      </Card>

      <Card id="cloudflare" title={<>Behind Cloudflare {fw.cloudflare && pill("ok", "real IPs on")}</>}
        sub="If your sites are proxied through Cloudflare, turn this on so your apps, logs and firewall see real visitor addresses.">
        <div class="stack">
          <p class="hint">Apps then get the visitor's address in <code>X-Real-IP</code> and <code>X-Forwarded-For</code>, and access logs, the WAF and rate limits see it too.</p>
          <form method="post" action={BASE + "/security/cloudflare"} class="row">
            <input type="hidden" name="enabled" value={fw.cloudflare ? "off" : "on"} />
            <button class={"btn" + (fw.cloudflare ? "" : " primary")}>{fw.cloudflare ? "Turn off" : "Use real visitor IPs"}</button>
          </form>
        </div>
      </Card>
    </>
  );
}

function Update({ init }) {
  const [v, setV] = useState(init);
  const u = v.Upd;
  return (
    <div class="stack">
      <Alert>{v.Err}</Alert>
      {u && <>
        <dl class="kv"><dt>Running</dt><dd><code>{u.current}</code></dd>
          {u.latest && <><dt>Latest</dt><dd><code>{u.latest}</code> {u.available ? pill("warn", "update available") : pill("ok", "up to date")}</dd></>}</dl>
        <Alert>{u.error}</Alert>
        {!u.configured ? <p class="hint">This build doesn't have an update source configured. See the README to set one up.</p> : <>
          <Act url={BASE + "/settings/update/check"} label="Check now" busyText="Checking…" show={() => null} done={setV} />
          {u.available && <Act url={BASE + "/settings/update"} cls="btn primary" label={"Install " + u.latest} busyText="Downloading and verifying…"
            confirm={`Install ${u.latest}? The panel restarts for a few seconds; sites keep running.`} done={(r) => r.OK && setTimeout(() => location.reload(), 5000)} />}
        </>}
      </>}
    </div>
  );
}

export function Settings({ d }) {
  const a = d.A || {};
  const p = d.Panel || {};
  const keep = (has, ph) => (has ? "saved, leave blank to keep, - to remove" : ph);
  return (
    <>
      <PageHead eyebrow="Server" title="Settings" sub="This server's address, notifications and updates." />

      <Card id="address" title="Server address" sub={<>A domain that points to this server. It gets a free HTTPS certificate and serves this panel at <code>/admin</code> and each site at <code>/site-name</code>.</>}>
        <form method="post" action={BASE + "/settings/address"} class="stack">
          <label class="field"><span>DNS name</span>
            <input name="host" defaultValue={p.host} placeholder={d.ReqHost} autocapitalize="none" spellcheck={false} />
            <small>{p.host ? <>Panel: <a href={`https://${p.host}/admin/`} data-native>https://{p.host}/admin/</a></> : "Ports 80 and 443 must be open to get a certificate."}</small></label>
          <label class="check"><input type="checkbox" name="port" defaultChecked={p.port} /><span><strong>Also allow access on port 2610</strong><br /><small class="hint">A direct address with a self-signed certificate, for when the domain isn't set up yet.</small></span></label>
          <div class="row"><button class="btn primary">Save address</button></div>
        </form>
      </Card>

      <Card id="alerts" title="Alerts" sub="Get notified when deploys fail, apps crash, the server runs low on resources, certificates near expiry or backups fail.">
        <form method="post" action={BASE + "/settings/alerts"} class="stack">
          <p class="section-label">Discord</p>
          <label class="field"><span>Webhook URL</span>
            <input name="discord" type="password" autocomplete="off" placeholder={keep(d.HasDiscord, "https://discord.com/api/webhooks/…")} />
            <small>Channel settings → Integrations → Webhooks → New webhook → Copy URL.</small></label>
          <p class="section-label">Telegram</p>
          <div class="grid2">
            <label class="field"><span>Bot token</span>
              <input name="telegram_token" type="password" autocomplete="off" placeholder={keep(d.HasTG, "123456:ABC…")} />
              <small>From @BotFather. Send your bot a message first so it can reply.</small></label>
            <label class="field"><span>Chat ID</span><input name="telegram_chat" defaultValue={a.telegram_chat} placeholder="123456789 or @channel" /></label>
          </div>
          <p class="section-label">Email</p>
          <div class="grid2">
            <label class="field"><span>SMTP server</span><input name="smtp_host" defaultValue={a.smtp_host} placeholder="smtp.example.com" /></label>
            <label class="field"><span>Port</span><input name="smtp_port" type="number" min="1" max="65535" defaultValue={a.smtp_port || 587} /><small>587 uses STARTTLS, 465 uses TLS. Unencrypted SMTP is refused.</small></label>
            <label class="field"><span>Username</span><input name="smtp_user" defaultValue={a.smtp_user} autocomplete="off" /></label>
            <label class="field"><span>Password</span><input name="smtp_pass" type="password" autocomplete="new-password" placeholder={d.HasPass ? "saved, leave blank to keep" : ""} /></label>
            <label class="field"><span>From</span><input name="mail_from" type="email" defaultValue={a.mail_from} placeholder="gripen@example.com" /></label>
            <label class="field"><span>To</span><input name="mail_to" defaultValue={a.mail_to} placeholder="you@example.com, ops@example.com" /></label>
          </div>
          <label class="check"><input type="checkbox" name="successes" defaultChecked={a.successes} /><span>Also send successful deploys and go-lives, not only problems</span></label>
          <div class="row"><button class="btn primary">Save alerts</button></div>
        </form>
        <Act url={BASE + "/settings/alerts/test"} label="Send a test" busyText="Sending…" />
        <p class="hint">Repeated alerts are grouped so you aren't flooded.</p>
      </Card>

      <Card id="update" title="Updates" sub="Gripen only installs updates that are signed by its publisher.">
        <Update init={d.Update || {}} />
      </Card>
    </>
  );
}

