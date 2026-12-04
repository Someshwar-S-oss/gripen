import { BASE, dur, gb, mb, pct, rate, relTime, typeName } from "../lib.js";
import { Alert, Ext, I, Logo, PageHead, Spark, Status, usePoll } from "../ui.jsx";

export function Dashboard({ d: first }) {
  // Numbers refresh in place every 15 seconds.
  const live = usePoll(BASE + "/", 15000, null);
  const d = live?.page === "dashboard" ? live.data : first;
  const st = d.Stats || {};
  const hist = st.Hist || [];
  const sites = d.Sites || [];
  return (
    <>
      <PageHead eyebrow="Overview" title={d.Host || "This server"}
        sub={`${st.Cores} vCPU · up ${dur(st.Uptime)}`}>
        <a class="btn primary" href={BASE + "/sites/new"}><I.plus />New site</a>
      </PageHead>
      <Alert>{d.Error}</Alert>

      <section class="stats" aria-label="Server usage">
        <div class="stat">
          <div class="stat-h"><span>CPU</span><strong>{Math.round(st.CPU || 0)}<small>%</small></strong></div>
          <Spark vals={hist.map((h) => h.CPU)} top={100} />
          <small>load {[st.Load1, st.Load5, st.Load15].map((l) => (l || 0).toFixed(2)).join(" · ")}</small>
        </div>
        <div class="stat">
          <div class="stat-h"><span>Memory</span><strong>{pct(st.MemUsed, st.MemTotal)}<small>%</small></strong></div>
          <Spark vals={hist.map((h) => h.Mem)} top={100} />
          <small>{gb(st.MemUsed)} of {gb(st.MemTotal)} GB</small>
        </div>
        <div class="stat">
          <div class="stat-h"><span>Network</span><strong>{rate(st.RxRate)}</strong></div>
          <Spark vals={hist.map((h) => h.Net)} />
          <small>in {rate(st.RxRate)} · out {rate(st.TxRate)}</small>
        </div>
        <div class="stat">
          <div class="stat-h"><span>Disk</span><strong>{pct(st.DiskUsed, st.DiskTotal)}<small>%</small></strong></div>
          <meter min="0" max="100" low="80" high="90" optimum="10" value={pct(st.DiskUsed, st.DiskTotal)} />
          <small>{gb(st.DiskUsed)} of {gb(st.DiskTotal)} GB used</small>
        </div>
      </section>

      <section class="section">
        <div class="section-h"><h2>Sites <span class="count">{sites.length}</span></h2>{sites.length > 0 && <span class="hint">Last hour</span>}</div>
        {sites.length ? (
          <div class="site-grid">{sites.map((s) => <SiteCard s={s} u={(d.Use || {})[s.name]} host={d.Host} />)}</div>
        ) : (
          <div class="empty card">
            <Logo />
            <h2>No sites yet</h2>
            <p class="muted">Deploy a Node.js or Python app, a static site, or proxy to a port.{d.Host && <> Each site is also served at <code>{d.Host}/NAME</code>.</>}</p>
            <a class="btn primary" href={BASE + "/sites/new"}>Create your first site</a>
          </div>
        )}
      </section>
    </>
  );
}

function SiteCard({ s, u, host }) {
  const doms = s.domains || [];
  return (
    <article class={"site-card " + (s.status === "active" ? "is-ok" : s.status === "failed" ? "is-bad" : "")}>
      <a class="site-card-link" href={`${BASE}/sites/${s.name}`} aria-label={"Open " + s.name} />
      <header>
        <div class="site-title"><span class="status-dot" aria-hidden="true" /><h3>{s.name}</h3></div>
        <span class="badge">{typeName(s.type)}{s.runtime && " · " + s.runtime}</span>
      </header>
      <ul class="urls">
        {doms.map((x) => <li><Ext href={"https://" + x}>{x}</Ext></li>)}
        {host && <li><Ext href={`https://${host}/${s.name}/`}>{host}/{s.name}</Ext></li>}
        {!doms.length && !host && <li class="muted">No address yet. Add a domain, or set this server's address in Settings.</li>}
      </ul>
      <dl class="metrics">
        <div><dt>Status</dt><dd><Status s={s.status} />{s.restarts > 0 && <small class="muted" title="Recent restarts"> ↻ {s.restarts}</small>}</dd></div>
        <div><dt>CPU</dt><dd>{u?.Hist ? <span class="use"><Spark vals={u.Hist} top={100} w={120} h={24} cls="" />{u.CPU.toFixed(1)}%</span> : <span class="muted">—</span>}</dd></div>
        <div><dt>Memory</dt><dd>{u?.Mem ? <span class="use"><Spark vals={u.MemHist} w={120} h={24} cls="" />{mb(u.Mem)}{u.MemMax ? <small>/{mb(u.MemMax)}</small> : null} MB</span> : <span class="muted">—</span>}</dd></div>
        <div><dt>Live release</dt><dd>{s.current ? relTime(s.current) : <span class="muted">none</span>}</dd></div>
      </dl>
    </article>
  );
}
