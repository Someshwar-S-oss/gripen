package web

import (
	"context"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"gripen/internal/api"
)

const maxUpload = 1 << 30

// --- rendering ---

func rate(bps float64) string {
	switch {
	case bps >= 1<<20:
		return fmt.Sprintf("%.1f MB/s", bps/(1<<20))
	case bps >= 1<<10:
		return fmt.Sprintf("%.0f KB/s", bps/(1<<10))
	}
	return fmt.Sprintf("%.0f B/s", bps)
}

func dur(d time.Duration) string {
	if d >= 48*time.Hour {
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
	if d >= time.Hour {
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dm", int(d.Minutes()))
}

// relTime turns a release ID (20261203-150405) into a readable UTC time.
func relTime(id string) string {
	t, err := time.Parse("20060102-150405", id)
	if err != nil {
		return id
	}
	return t.Format("Jan 2, 15:04 UTC")
}

// render answers a page request: the app shell for a browser navigation,
// or the page's data (plus who's signed in and any flash message) as JSON.
func (s *Server) render(w http.ResponseWriter, r *http.Request, name, title string, data any) {
	if !wantsJSON(r) {
		shell(w)
		return
	}
	out := map[string]any{"page": name, "title": title, "data": data}
	if sess := current(r); sess != nil {
		s.sess.mu.Lock()
		out["user"], out["flash"], sess.flash = sess.user, sess.flash, ""
		s.sess.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, out)
}

// frag answers an in-page action with its result as JSON.
func (s *Server) frag(w http.ResponseWriter, _ string, data any) {
	writeJSON(w, http.StatusOK, data)
}

func (s *Server) flash(w http.ResponseWriter, r *http.Request, msg string) {
	if sess := current(r); sess != nil {
		s.sess.mu.Lock()
		sess.flash = msg
		s.sess.mu.Unlock()
	}
}

func (s *Server) back(w http.ResponseWriter, r *http.Request, to, msg string) {
	s.flash(w, r, msg)
	http.Redirect(w, r, Base+to, http.StatusSeeOther)
}

// siteName validates the {name} path segment before it goes anywhere near
// a root request path.
func siteName(w http.ResponseWriter, r *http.Request) (string, bool) {
	n := r.PathValue("name")
	if !api.ValidName(n) {
		http.NotFound(w, r)
		return "", false
	}
	return n, true
}

func actor(r *http.Request) string {
	if sess := current(r); sess != nil {
		return sess.user
	}
	return "token:" + r.PathValue("name")
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

func siteFromForm(get func(string) string) api.Site {
	mem, _ := strconv.Atoi(get("memory_mb"))
	return api.Site{
		Name: strings.TrimSpace(get("name")), Type: get("type"), Domains: splitList(get("domains")),
		Runtime: get("runtime"), StartCmd: get("start_cmd"), InstallCmd: get("install_cmd"),
		Upstream: get("upstream"), PublicDir: get("public_dir"), SPA: get("spa") == "on", MemoryMB: mem,
		ZeroDowntime: get("zero_downtime") == "on", HealthPath: strings.TrimSpace(get("health_path")),
		Repo: strings.TrimSpace(get("repo")), Branch: strings.TrimSpace(get("branch")),
		AutoDeploy: get("auto_deploy"), WAF: get("waf"),
	}
}

func envText(env map[string]string) string {
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(env)) {
		fmt.Fprintf(&b, "%s=%s\n", k, env[k])
	}
	return b.String()
}

// --- pages ---

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	var sites []api.Site
	err := s.root.Do(r.Context(), actor(r), "GET", "/sites", nil, &sites)
	d := map[string]any{"Sites": sites, "Stats": s.stats.snapshot(), "Use": s.siteUsage(), "Host": s.panel(r.Context(), actor(r)).Host}
	if err != nil {
		d["Error"] = err.Error()
	}
	s.render(w, r, "dashboard", "Dashboard", d)
}

func (s *Server) installedRuntimes(ctx context.Context, who string) []api.Runtime {
	var all, out []api.Runtime
	s.root.Do(ctx, who, "GET", "/runtimes", nil, &all)
	for _, rt := range all {
		if rt.Installed {
			out = append(out, rt)
		}
	}
	return out
}

func (s *Server) newSitePage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "site_new", "New site", map[string]any{
		"Runtimes": s.installedRuntimes(r.Context(), actor(r)),
		"Form":     map[string]string{"type": r.URL.Query().Get("type"), "memory_mb": "256", "zero_downtime": "on", "source": "upload", "branch": "main"},
	})
}

// createSite handles the wizard: a multipart form whose last field is an
// optional first release, streamed straight to root without buffering here.
func (s *Server) createSite(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "expected a multipart form", http.StatusBadRequest)
		return
	}
	form := map[string]string{}
	var archive *multipart.Part
	for {
		p, err := mr.NextPart()
		if err != nil {
			break
		}
		if p.FormName() == "archive" {
			if p.FileName() != "" {
				archive = p
				break
			}
			continue
		}
		v, _ := io.ReadAll(io.LimitReader(p, 64<<10))
		form[p.FormName()] = string(v)
	}
	if form["source"] != "git" {
		form["repo"], form["auto_deploy"] = "", ""
	}
	retry := func(msg string) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.render(w, r, "site_new", "New site", map[string]any{
			"Runtimes": s.installedRuntimes(r.Context(), actor(r)), "Form": form, "Error": msg,
		})
	}
	site := siteFromForm(func(k string) string { return form[k] })
	if err := site.Normalize(); err != nil {
		retry(err.Error())
		return
	}
	env, err := api.ParseEnv(form["env"])
	if err != nil {
		retry("Environment: " + err.Error())
		return
	}
	if err := s.root.Do(r.Context(), actor(r), "POST", "/sites", site, nil); err != nil {
		retry(err.Error())
		return
	}
	msg := "Site " + site.Name + " created."
	if len(env) > 0 && site.HasService() {
		if err := s.root.Do(r.Context(), actor(r), "PUT", "/sites/"+site.Name+"/env", env, nil); err != nil {
			msg += " Saving environment failed: " + err.Error()
		}
	}
	switch {
	case site.Repo != "" && strings.HasPrefix(site.Repo, "https://"):
		s.buildInBackground(actor(r), site.Name, "")
		msg += " Building from " + site.Repo + "; follow it under Activity."
	case site.Repo != "":
		msg += " Add the deploy key below to the repository, then press Build."
	case archive != nil:
		id, _, err := s.deployTo(r, site.Name, archive)
		if err != nil {
			msg += " First deploy failed: " + err.Error()
		} else {
			msg += " Release " + id + " is live."
		}
	default:
		msg += " Upload a build to go live."
	}
	s.back(w, r, "/sites/"+site.Name, msg)
}

func (s *Server) sitePage(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	var site api.Site
	if err := s.root.Do(r.Context(), actor(r), "GET", "/sites/"+name, nil, &site); err != nil {
		s.back(w, r, "/", err.Error())
		return
	}
	var env map[string]string
	s.root.Do(r.Context(), actor(r), "GET", "/sites/"+name+"/env", nil, &env)
	s.render(w, r, "site", site.Name, map[string]any{
		"Site": site, "Env": envText(env), "Token": tokenInfo(s.tokenFor(name)), "Error": "", "Hook": s.hookSecret(name) != "", "Host": s.panel(r.Context(), actor(r)).Host,
		"Runtimes": s.installedRuntimes(r.Context(), actor(r)),
	})
}

func (s *Server) releasesFrag(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	var site api.Site
	err := s.root.Do(r.Context(), actor(r), "GET", "/sites/"+name, nil, &site)
	s.frag(w, "releases", map[string]any{"Site": site, "Error": errStr(err)})
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// deployTo streams an archive to root and collects the (bounded) output.
func (s *Server) deployTo(r *http.Request, name string, body io.Reader) (string, string, error) {
	return s.runOp(r.Context(), actor(r), "/sites/"+name+"/deploy", body)
}

// tailBuffer keeps the last 64 KiB written to it.
type tailBuffer struct{ b []byte }

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 64<<10 {
		t.b = t.b[len(t.b)-64<<10:]
	}
	return len(p), nil
}
func (t *tailBuffer) String() string { return string(t.b) }

func (s *Server) deploy(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	mr, err := r.MultipartReader()
	var part *multipart.Part
	form := map[string]string{} // fields before the file: when to go live
	for err == nil {
		if part, err = mr.NextPart(); err == nil {
			if part.FormName() == "archive" && part.FileName() != "" {
				break
			}
			v, _ := io.ReadAll(io.LimitReader(part, 4096))
			form[part.FormName()] = string(v)
		}
	}
	if part == nil || err != nil {
		s.frag(w, "op-result", map[string]any{"Err": "choose a .tar.gz or .zip file first"})
		return
	}
	q, what, err := goLiveQuery(func(k string) string { return form[k] })
	if err != nil {
		s.frag(w, "op-result", map[string]any{"Err": err.Error()})
		return
	}
	id, logText, err := s.runOp(r.Context(), actor(r), "/sites/"+name+"/deploy"+q, part)
	if err == nil {
		w.Header().Set("HX-Trigger", "deployed")
	}
	s.frag(w, "op-result", map[string]any{"OK": id != "", "Msg": "Release " + id + " is " + what + ".", "Err": errStr(err), "Log": logText})
}

func (s *Server) rollback(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	err := s.root.Do(r.Context(), actor(r), "POST", "/sites/"+name+"/rollback", map[string]string{"release": r.PostFormValue("release")}, nil)
	var site api.Site
	s.root.Do(r.Context(), actor(r), "GET", "/sites/"+name, nil, &site)
	s.frag(w, "releases", map[string]any{"Site": site, "Error": errStr(err)})
}

func (s *Server) restart(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	msg := "Restarted."
	if err := s.root.Do(r.Context(), actor(r), "POST", "/sites/"+name+"/restart", nil, nil); err != nil {
		msg = "Restart failed: " + err.Error()
	}
	s.back(w, r, "/sites/"+name, msg)
}

func (s *Server) saveEnv(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	env, err := api.ParseEnv(r.PostFormValue("env"))
	if err == nil {
		err = s.root.Do(r.Context(), actor(r), "PUT", "/sites/"+name+"/env", env, nil)
	}
	msg := "Environment saved; the app was restarted."
	if err != nil {
		msg = "Environment not saved: " + err.Error()
	}
	s.back(w, r, "/sites/"+name+"#env", msg)
}

func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	site := siteFromForm(r.PostFormValue)
	msg := "Settings saved."
	if err := s.root.Do(r.Context(), actor(r), "PUT", "/sites/"+name, site, nil); err != nil {
		msg = "Settings not saved: " + err.Error()
	}
	s.back(w, r, "/sites/"+name+"#settings", msg)
}

func (s *Server) deleteSite(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	if r.PostFormValue("confirm") != name {
		s.back(w, r, "/sites/"+name+"#danger", "Type the site name to confirm deletion.")
		return
	}
	if err := s.root.Do(r.Context(), actor(r), "DELETE", "/sites/"+name, nil, nil); err != nil {
		s.back(w, r, "/sites/"+name+"#danger", "Delete failed: "+err.Error())
		return
	}
	s.store.mu.Lock()
	s.dropTokens(name)
	delete(s.store.st.Hooks, name)
	s.store.save()
	s.store.mu.Unlock()
	s.back(w, r, "/", "Site "+name+" deleted.")
}

func (s *Server) newToken(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	tok, err := s.issueToken(name)
	s.frag(w, "token", map[string]any{"Token": tok, "Err": errStr(err), "URL": "https://" + r.Host + Base, "Site": name, "Pin": pinFor(r, s.certPin)})
}

func (s *Server) logsFrag(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	resp, err := s.root.Raw(r.Context(), actor(r), "GET", "/sites/"+name+"/logs?n=150", nil)
	text := errStr(err)
	if err == nil {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		text = string(b)
	}
	s.frag(w, "logs", text)
}

type dnsRow struct {
	Domain, State, Msg string
}

func (s *Server) dnsCheck(w http.ResponseWriter, r *http.Request) {
	var mine []string
	for _, ip := range PublicIPs() {
		mine = append(mine, ip.String())
	}
	var rows []dnsRow
	for i, d := range splitList(strings.ToLower(r.URL.Query().Get("domains"))) {
		if i == 10 {
			break
		}
		if !api.ValidDomain(d) {
			rows = append(rows, dnsRow{d, "bad", "not a valid domain name"})
			continue
		}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, strings.Replace(d, "*.", "gripen-check.", 1))
		cancel()
		var got []string
		match := false
		for _, a := range addrs {
			got = append(got, a.IP.String())
			match = match || slices.Contains(mine, a.IP.String())
		}
		switch {
		case err != nil || len(got) == 0:
			rows = append(rows, dnsRow{d, "bad", "no A/AAAA record yet; HTTPS will fail until DNS points here"})
		case match:
			rows = append(rows, dnsRow{d, "ok", "points to this server"})
		case len(mine) == 0:
			rows = append(rows, dnsRow{d, "warn", "resolves to " + strings.Join(got, ", ") + "; this server has no public IP on its interfaces to compare"})
		default:
			rows = append(rows, dnsRow{d, "warn", "resolves to " + strings.Join(got, ", ") + ", not this server (" + strings.Join(mine, ", ") + "). Fine if it's proxied through Cloudflare."})
		}
	}
	s.frag(w, "dns", rows)
}

func (s *Server) runtimesPage(w http.ResponseWriter, r *http.Request) {
	var rts []api.Runtime
	err := s.root.Do(r.Context(), actor(r), "GET", "/runtimes", nil, &rts)
	s.render(w, r, "runtimes", "Runtimes", map[string]any{"Runtimes": rts, "Error": errStr(err)})
}

func (s *Server) installRuntime(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !api.ValidRuntime(name) {
		http.NotFound(w, r)
		return
	}
	resp, err := s.root.Raw(r.Context(), actor(r), "POST", "/runtimes/"+name, nil)
	var out tailBuffer
	if err == nil {
		_, err = api.StreamResult(resp.Body, &out)
		resp.Body.Close()
	}
	s.frag(w, "op-result", map[string]any{"OK": err == nil, "Msg": name + " installed. Refresh to see it in the list.", "Err": errStr(err), "Log": out.String()})
}

// --- token API (CLI) ---

// pipe forwards root's response, flushing as it goes so deploy output streams.
func (s *Server) pipe(w http.ResponseWriter, r *http.Request, method, path string, body io.Reader) {
	resp, err := s.root.Raw(r.Context(), actor(r), method, path, body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	rc := http.NewResponseController(w)
	buf := make([]byte, 16<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			w.Write(buf[:n])
			rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) apiSite(w http.ResponseWriter, r *http.Request, site string) {
	s.pipe(w, r, "GET", "/sites/"+site, nil)
}

func (s *Server) apiDeploy(w http.ResponseWriter, r *http.Request, site string) {
	s.pipe(w, r, "POST", "/sites/"+site+"/deploy"+apiGoLive(r.URL.Query()), http.MaxBytesReader(w, r.Body, maxUpload))
}

func (s *Server) apiRollback(w http.ResponseWriter, r *http.Request, site string) {
	s.pipe(w, r, "POST", "/sites/"+site+"/rollback"+apiGoLive(r.URL.Query()), http.MaxBytesReader(w, r.Body, 4096))
}

func (s *Server) apiLogs(w http.ResponseWriter, r *http.Request, site string) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	s.pipe(w, r, "GET", fmt.Sprintf("/sites/%s/logs?n=%d", site, max(n, 1)), nil)
}

// pinFor is the panel certificate's fingerprint when the request came in on
// the direct port; behind Caddy the certificate is publicly trusted.
func pinFor(r *http.Request, pin string) string {
	if r.TLS != nil {
		return pin
	}
	return ""
}

// tokenInfo is what the UI needs to know about a deploy token: not its hash.
func tokenInfo(t *Token) any {
	if t == nil {
		return nil
	}
	return map[string]any{"Created": t.Created}
}
