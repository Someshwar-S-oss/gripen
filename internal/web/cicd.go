package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"gripen/internal/api"
)

// goLiveQuery turns the deploy form's "when" choice into root's query
// string. The browser fills "at" (UTC, RFC 3339) from the local
// datetime-local input; without JavaScript at_local is read as UTC.
func goLiveQuery(get func(string) string) (string, string, error) {
	switch get("golive") {
	case "stage":
		return "?stage=1", "staged", nil
	case "schedule":
		at := get("at")
		if at == "" && get("at_local") != "" {
			at = get("at_local") + ":00Z"
		}
		t, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return "", "", errors.New("pick a date and time for the go-live")
		}
		return "?at=" + url.QueryEscape(t.UTC().Format(time.RFC3339)), "scheduled for " + t.UTC().Format("Jan 2, 15:04 UTC"), nil
	}
	return "", "live", nil
}

// apiGoLive forwards only the go-live parameters of a CLI request; root
// validates them again.
func apiGoLive(q url.Values) string {
	v := url.Values{}
	if q.Get("stage") == "1" {
		v.Set("stage", "1")
	}
	if at := q.Get("at"); at != "" {
		v.Set("at", at)
	}
	if len(v) == 0 {
		return ""
	}
	return "?" + v.Encode()
}

// runOp calls a streaming root operation and collects its output.
func (s *Server) runOp(ctx context.Context, who, path string, body io.Reader) (string, string, error) {
	resp, err := s.root.Raw(ctx, who, "POST", path, body)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	var out tailBuffer
	id, err := api.StreamResult(resp.Body, &out)
	return id, out.String(), err
}

// buildInBackground starts a git build that outlives the request; its
// output lands in the release log and the site's activity.
func (s *Server) buildInBackground(who, name, query string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		if _, _, err := s.runOp(ctx, who, "/sites/"+name+"/build"+query, nil); err != nil {
			log.Printf("build %s: %v", name, err)
		}
	}()
}

func (s *Server) build(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	q, what, err := goLiveQuery(r.PostFormValue)
	if err != nil {
		s.frag(w, "op-result", map[string]any{"Err": err.Error()})
		return
	}
	id, logText, err := s.runOp(r.Context(), actor(r), "/sites/"+name+"/build"+q, nil)
	if err == nil {
		w.Header().Set("HX-Trigger", "deployed")
	}
	s.frag(w, "op-result", map[string]any{"OK": id != "", "Msg": "Release " + id + " is " + what + ".", "Err": errStr(err), "Log": logText})
}

func (s *Server) schedule(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	q, what, err := goLiveQuery(func(k string) string {
		if k == "golive" {
			return "schedule"
		}
		return r.PostFormValue(k)
	})
	if err == nil {
		err = s.root.Do(r.Context(), actor(r), "POST", "/sites/"+name+"/rollback"+q, map[string]string{"release": r.PostFormValue("release")}, nil)
	}
	msg := "Release " + r.PostFormValue("release") + " " + what + "."
	if err != nil {
		msg = "Not scheduled: " + err.Error()
	}
	s.back(w, r, "/sites/"+name+"#deploy", msg)
}

func (s *Server) cancelSchedule(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	err := s.root.Do(r.Context(), actor(r), "DELETE", "/sites/"+name+"/schedule", nil, nil)
	var site api.Site
	s.root.Do(r.Context(), actor(r), "GET", "/sites/"+name, nil, &site)
	s.frag(w, "releases", map[string]any{"Site": site, "Error": errStr(err)})
}

func (s *Server) releaseLog(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	id := r.PathValue("id")
	if !ok || !api.ValidReleaseID(id) {
		http.NotFound(w, r)
		return
	}
	s.pipe(w, r, "GET", "/sites/"+name+"/releases/"+id+"/log", nil)
}

func (s *Server) activityFrag(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	var site api.Site
	s.root.Do(r.Context(), actor(r), "GET", "/sites/"+name, nil, &site)
	s.frag(w, "activity", site)
}

// --- GitHub webhook ---

func (s *Server) hookSecret(site string) string {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	return s.store.st.Hooks[site]
}

func (s *Server) newHook(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	secret := randToken(24)
	s.store.mu.Lock()
	if s.store.st.Hooks == nil {
		s.store.st.Hooks = map[string]string{}
	}
	s.store.st.Hooks[name] = secret
	err := s.store.save()
	s.store.mu.Unlock()
	s.frag(w, "hook", map[string]any{"Secret": secret, "Err": errStr(err), "URL": "https://" + r.Host + Base + "/hooks/github/" + name})
}

// githubHook builds the site when GitHub reports a push to its branch.
// Requests are authenticated by HMAC-SHA256 over the body with the site's
// secret, so the endpoint needs no session and no token.
func (s *Server) githubHook(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	secret := ""
	if api.ValidName(name) {
		secret = s.hookSecret(name)
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil || secret == "" {
		http.Error(w, "unknown hook", http.StatusNotFound)
		return
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(r.Header.Get("X-Hub-Signature-256"))) {
		log.Printf("webhook %s: bad signature from %s", name, clientIP(r))
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}
	switch r.Header.Get("X-GitHub-Event") {
	case "ping":
		fmt.Fprintln(w, "pong")
		return
	case "push":
	default:
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintln(w, "ignored event")
		return
	}
	var push struct {
		Ref     string `json:"ref"`
		Deleted bool   `json:"deleted"`
	}
	json.Unmarshal(body, &push)
	var site api.Site
	if err := s.root.Do(r.Context(), "github", "GET", "/sites/"+name, nil, &site); err != nil {
		http.Error(w, "unknown site", http.StatusNotFound)
		return
	}
	if site.AutoDeploy == "" || push.Deleted || push.Ref != "refs/heads/"+site.Branch {
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, "ignored: auto-deploy is %q, branch %s\n", site.AutoDeploy, site.Branch)
		return
	}
	q := ""
	if site.AutoDeploy == "stage" {
		q = "?stage=1"
	}
	s.buildInBackground("github", name, q) // GitHub gives up after 10 s; builds take longer
	w.WriteHeader(http.StatusAccepted)
	fmt.Fprintln(w, "build started")
}

// --- security page ---

func (s *Server) securityPage(w http.ResponseWriter, r *http.Request) {
	var sec api.Security
	var fw api.Firewall
	err := errors.Join(s.root.Do(r.Context(), actor(r), "GET", "/security", nil, &sec),
		s.root.Do(r.Context(), actor(r), "GET", "/firewall", nil, &fw))
	_, panelPort, _ := net.SplitHostPort(s.cfg.Listen)
	s.render(w, r, "security", "Security", map[string]any{"Sec": sec, "FW": fw, "PanelPort": panelPort, "Error": errStr(err)})
}

func (s *Server) securityOp(w http.ResponseWriter, r *http.Request) {
	op := r.PathValue("op")
	path, msg := "/security/waf", "Coraza WAF with the OWASP Core Rule Set is installed. Turn it on per site under Settings."
	if op == "fail2ban" {
		_, port, _ := net.SplitHostPort(s.cfg.Listen)
		path, msg = "/security/fail2ban?panel_port="+url.QueryEscape(port), "fail2ban is protecting SSH and the panel."
	} else if op != "waf" {
		http.NotFound(w, r)
		return
	}
	_, logText, err := s.runOp(r.Context(), actor(r), path, nil)
	s.frag(w, "op-result", map[string]any{"OK": err == nil, "Msg": msg + " Refresh to see the status.", "Err": errStr(err), "Log": logText})
}

func (s *Server) unban(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.PostFormValue("ip"))
	msg := "Unbanned " + ip + "."
	if err := s.root.Do(r.Context(), actor(r), "POST", "/security/unban", map[string]string{"ip": ip}, nil); err != nil {
		msg = "Unban failed: " + err.Error()
	}
	s.back(w, r, "/security", msg)
}

// --- token API additions ---

func (s *Server) apiBuild(w http.ResponseWriter, r *http.Request, site string) {
	s.pipe(w, r, "POST", "/sites/"+site+"/build"+apiGoLive(r.URL.Query()), nil)
}

func (s *Server) apiCancel(w http.ResponseWriter, r *http.Request, site string) {
	s.pipe(w, r, "DELETE", "/sites/"+site+"/schedule", nil)
}
