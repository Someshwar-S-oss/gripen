// Package root is gripen-root: the only process that runs as root. It
// listens on a unix socket that only root and the gripen user can reach,
// checks the peer's uid on every connection, and re-validates every request.
// Nothing it exposes runs code as root: site code runs as per-site users.
package root

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"gripen/internal/api"
)

type Server struct {
	mu        sync.Mutex // guards sites/env and serializes unit + caddy writes
	sites     map[string]*api.Site
	env       map[string]map[string]string
	locks     sync.Map // site name -> *sync.Mutex, held during deploy/rollback/delete
	allow     map[int]bool
	fw        api.Firewall         // confirmed firewall config
	panel     api.Panel            // this server's own address
	dbs       map[string]*dbRecord // engine/name -> database
	feed      []api.FeedEvent      // recent events for alerts; memory only
	seq       int64
	fwPending *fwPending // unconfirmed firewall change
}

type stateFile struct {
	Sites     map[string]*api.Site         `json:"sites"`
	Env       map[string]map[string]string `json:"env"`
	Firewall  api.Firewall                 `json:"firewall"`
	Databases map[string]*dbRecord         `json:"databases,omitempty"`
	Panel     api.Panel                    `json:"panel"`
}

var errNotFound = errors.New("no such site")

// Serve runs gripen-root on sock. webUser is the account gripen-web runs as.
func Serve(sock, webUser string) error {
	s := &Server{sites: map[string]*api.Site{}, env: map[string]map[string]string{}, dbs: map[string]*dbRecord{}, allow: map[int]bool{0: true}}
	wu, err := lookupUser(webUser)
	if err != nil {
		return fmt.Errorf("web user %q: %w", webUser, err)
	}
	s.allow[wu.uid] = true
	// Parents first, so MkdirAll never creates them with a child's mode.
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{"/etc/gripen", 0o755}, {"/var/lib/gripen", 0o755}, {"/opt/gripen", 0o755},
		{StateDir, 0o700}, {filepath.Join(StateDir, "tmp"), 0o700}, {EnvDir, 0o700},
		{RunDir, 0o755}, {SitesDir, 0o711}, {RuntimeDir, 0o755},
	} {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return err
		}
		if err := os.Chmod(d.path, d.mode); err != nil {
			return err
		}
	}
	if err := s.load(); err != nil {
		return err
	}
	ensureCaddyMain()
	ensureWebUnit()
	s.mu.Lock()
	if s.fw.Enabled {
		if err := applyFirewall(s.fw); err != nil {
			log.Printf("firewall: %v", err)
		}
	}
	// After an upgrade, units pick up the new template; only changed apps restart.
	for _, st := range s.sites {
		if st.HasService() {
			s.syncUnits(st)
		}
	}
	if err := applyCaddy(s.list(), s.panel); err != nil {
		log.Printf("caddy: %v", err) // keep serving; the panel shows the error on the next change
	}
	var static []string
	for _, st := range s.sites {
		if st.Type == api.TypeStatic {
			static = append(static, st.Name)
		}
	}
	s.save()
	s.mu.Unlock()
	// Static releases that went live before sealing existed get sealed now;
	// one that can't be is taken offline rather than served.
	for _, name := range static {
		if cur := filepath.Base(readlink(siteDir(name), "current")); api.ValidReleaseID(cur) {
			if err := sealRelease(name, cur); err != nil {
				os.Remove(filepath.Join(siteDir(name), "current"))
				s.event(name, false, "Release %s taken offline: %v", cur, err)
			}
		}
	}
	go s.scheduler()

	os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	if err := os.Chown(sock, 0, wu.gid); err != nil {
		return err
	}
	if err := os.Chmod(sock, 0o660); err != nil {
		return err
	}
	log.Printf("gripen-root listening on %s", sock)
	srv := &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, peerKey{}, peerUID(c))
		},
	}
	return srv.Serve(ln)
}

// syncUnits brings a site's units up to date; call with s.mu held. Sites
// from before blue-green slots (one gs-NAME.service) move to slot a, which
// keeps the same port, so Caddy needs no change and the app restarts once.
func (s *Server) syncUnits(st *api.Site) {
	if st.AltPort == 0 {
		p, err := s.freePort(st.Port)
		if err != nil {
			log.Printf("site %s: %v", st.Name, err)
			return
		}
		st.AltPort = p
	}
	changed, err := writeUnits(st)
	if err != nil {
		log.Printf("site %s units: %v", st.Name, err)
		return
	}
	legacy := filepath.Join(UnitDir, st.User()+".service")
	if _, err := os.Stat(legacy); err == nil {
		log.Printf("site %s: moving %s to slot units", st.Name, filepath.Base(legacy))
		run("systemctl", "disable", "--now", filepath.Base(legacy))
		os.Remove(legacy)
		run("systemctl", "daemon-reload")
		if cur := readlink(siteDir(st.Name), "current"); cur != "" {
			setLink(st.Name, "slot-a", filepath.Base(cur))
			st.Slot = "a"
			run("systemctl", "enable", "--now", unitFor(st, "a"))
		}
		return
	}
	if changed && st.Slot != "" {
		log.Printf("site %s: units updated, restarting", st.Name)
		run("systemctl", "try-restart", liveUnit(st))
	}
}

type peerKey struct{}

// peerUID reads SO_PEERCRED; -1 if unknown.
func peerUID(c net.Conn) int {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1
	}
	uid := -1
	raw.Control(func(fd uintptr) {
		if cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
			uid = int(cred.Uid)
		}
	})
	return uid
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /sites", s.listSites)
	mux.HandleFunc("POST /sites", s.createSite)
	mux.HandleFunc("GET /sites/{name}", s.getSite)
	mux.HandleFunc("PUT /sites/{name}", s.updateSite)
	mux.HandleFunc("DELETE /sites/{name}", s.deleteSite)
	mux.HandleFunc("POST /sites/{name}/deploy", s.deploy)
	mux.HandleFunc("POST /sites/{name}/rollback", s.rollback)
	mux.HandleFunc("POST /sites/{name}/restart", s.restart)
	mux.HandleFunc("GET /sites/{name}/env", s.getEnv)
	mux.HandleFunc("PUT /sites/{name}/env", s.putEnv)
	mux.HandleFunc("GET /sites/{name}/logs", s.logs)
	mux.HandleFunc("POST /sites/{name}/build", s.build)
	mux.HandleFunc("DELETE /sites/{name}/schedule", s.cancelSchedule)
	mux.HandleFunc("GET /sites/{name}/releases/{id}/log", s.releaseLog)
	mux.HandleFunc("GET /security", s.security)
	mux.HandleFunc("POST /security/fail2ban", s.installFail2ban)
	mux.HandleFunc("POST /security/unban", s.unban)
	mux.HandleFunc("POST /security/waf", s.installWAF)
	mux.HandleFunc("GET /events", s.events)
	mux.HandleFunc("GET /usage", s.usage)
	mux.HandleFunc("GET /firewall", s.getFirewall)
	mux.HandleFunc("GET /panel", s.getPanel)
	mux.HandleFunc("PUT /panel", s.putPanel)
	mux.HandleFunc("POST /db/engine/{engine}/{action}", s.dbEngine)
	mux.HandleFunc("PUT /firewall", s.putFirewall)
	mux.HandleFunc("POST /firewall/confirm", s.confirmFirewall)
	mux.HandleFunc("PUT /cloudflare", s.putCloudflare)
	mux.HandleFunc("GET /db", s.dbStatus)
	mux.HandleFunc("POST /db", s.dbCreate)
	mux.HandleFunc("POST /db/install/{engine}", s.dbInstall)
	mux.HandleFunc("GET /db/{engine}/{name}", s.dbCreds)
	mux.HandleFunc("DELETE /db/{engine}/{name}", s.dbDrop)
	mux.HandleFunc("POST /dbclient/{engine}/{name}", s.dbClient)
	mux.HandleFunc("GET /sites/{name}/sqlite", s.sqliteFiles)
	mux.HandleFunc("POST /sites/{name}/sqlite", s.sqliteQuery)
	mux.HandleFunc("GET /sites/{name}/sqlite/dump", s.sqliteDump)
	mux.HandleFunc("GET /sites/{name}/backup", s.backup)
	mux.HandleFunc("POST /sites/{name}/restore", s.restore)
	mux.HandleFunc("GET /update", s.updateInfo)
	mux.HandleFunc("POST /update", s.update)
	mux.HandleFunc("GET /runtimes", s.listRuntimes)
	mux.HandleFunc("POST /runtimes/{name}", s.installRuntime)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, _ := r.Context().Value(peerKey{}).(int)
		if !s.allow[uid] {
			log.Printf("rejected connection from uid %d", uid)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet {
			log.Printf("audit uid=%d actor=%q %s %s", uid, r.Header.Get("X-Gripen-Actor"), r.Method, r.URL.Path)
		}
		mux.ServeHTTP(w, r)
	})
}

// --- state ---

func (s *Server) load() error {
	b, err := os.ReadFile(filepath.Join(StateDir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st stateFile
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("state.json: %w", err)
	}
	if st.Sites != nil {
		s.sites = st.Sites
	}
	if st.Env != nil {
		s.env = st.Env
	}
	if st.Databases != nil {
		s.dbs = st.Databases
	}
	s.fw = st.Firewall
	s.panel = st.Panel
	return nil
}

// save must be called with s.mu held.
func (s *Server) save() error {
	b, err := json.MarshalIndent(stateFile{s.sites, s.env, s.fw, s.dbs, s.panel}, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(StateDir, "state.json"), b, 0o600)
}

// list returns copies of all sites; call with s.mu held.
func (s *Server) list() []*api.Site {
	out := make([]*api.Site, 0, len(s.sites))
	for _, st := range s.sites {
		c := *st
		out = append(out, &c)
	}
	return out
}

func (s *Server) site(name string) (api.Site, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.sites[name]
	if !ok {
		return api.Site{}, errNotFound
	}
	return *st, nil
}

func (s *Server) lockSite(name string) func() {
	m, _ := s.locks.LoadOrStore(name, &sync.Mutex{})
	m.(*sync.Mutex).Lock()
	return m.(*sync.Mutex).Unlock
}

// --- helpers ---

func reply(w http.ResponseWriter, v any, err error) {
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errNotFound) {
			code = http.StatusNotFound
		}
		http.Error(w, err.Error(), code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func decode(r *http.Request, v any) error {
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(v)
}

// fill adds live status and releases to a site copy.
func fill(st *api.Site, status string) {
	st.Releases, st.Current = releases(st)
	if st.HasService() && st.Slot != "" {
		st.Restarts, _ = strconv.Atoi(nRestarts(liveUnit(st)))
	}
	switch {
	case st.Current == "" && st.Type != api.TypeProxy:
		st.Status = "no release"
	case st.HasService():
		st.Status = status
	default:
		st.Status = "active"
	}
}

func (s *Server) domainOwner(d, except string) string {
	for _, o := range s.sites {
		if o.Name != except && slices.Contains(o.Domains, d) {
			return o.Name
		}
	}
	return ""
}

func (s *Server) freePort(also ...int) (int, error) {
	used := map[int]bool{}
	for _, o := range s.sites {
		used[o.Port], used[o.AltPort] = true, true
	}
	for _, p := range also {
		used[p] = true
	}
	for p := 3001; p < 4000; p++ {
		if used[p] {
			continue
		}
		if ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p)); err == nil {
			ln.Close()
			return p, nil
		}
	}
	return 0, errors.New("no free port in 3001-3999")
}

func runtimeReady(rt string) error {
	bin := filepath.Join(RuntimeDir, rt, "bin", "node")
	if rt == "python3" {
		bin = "/usr/bin/python3"
	}
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("runtime %s is not installed; install it under Runtimes first", rt)
	}
	return nil
}

// --- handlers ---

func (s *Server) listSites(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	sites := s.list()
	s.mu.Unlock()
	slices.SortFunc(sites, func(a, b *api.Site) int { return a.Created.Compare(b.Created) })
	var units []string
	for _, st := range sites {
		units = append(units, liveUnit(st))
	}
	status := unitStatus(units)
	for i, st := range sites {
		fill(st, status[i])
		st.Releases = nil
	}
	reply(w, sites, nil)
}

func (s *Server) getSite(w http.ResponseWriter, r *http.Request) {
	st, err := s.site(r.PathValue("name"))
	if err == nil {
		fill(&st, unitStatus([]string{liveUnit(&st)})[0])
		if st.Repo != "" {
			st.DeployKey = deployKey(st.Name)
		}
	}
	reply(w, st, err)
}

func (s *Server) createSite(w http.ResponseWriter, r *http.Request) {
	var in api.Site
	if err := decode(r, &in); err != nil {
		reply(w, nil, err)
		return
	}
	st, err := s.create(in)
	reply(w, st, err)
}

func (s *Server) create(in api.Site) (*api.Site, error) {
	st := &api.Site{Name: in.Name, Type: in.Type, Domains: in.Domains, Runtime: in.Runtime,
		StartCmd: in.StartCmd, InstallCmd: in.InstallCmd, Upstream: in.Upstream,
		PublicDir: in.PublicDir, SPA: in.SPA, MemoryMB: in.MemoryMB, Created: time.Now().UTC(),
		ZeroDowntime: in.ZeroDowntime, HealthPath: in.HealthPath, Repo: in.Repo, Branch: in.Branch,
		AutoDeploy: in.AutoDeploy, WAF: in.WAF}
	if err := st.Normalize(); err != nil {
		return nil, err
	}
	if st.WAF != "" && !wafAvailable() {
		return nil, errNoWAF
	}
	if st.HasService() {
		if err := runtimeReady(st.Runtime); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sites[st.Name]; ok {
		return nil, fmt.Errorf("site %s already exists", st.Name)
	}
	for _, d := range st.Domains {
		if o := s.domainOwner(d, ""); o != "" {
			return nil, fmt.Errorf("%s is already used by site %s", d, o)
		}
	}
	if st.HasService() {
		p, err := s.freePort()
		if err != nil {
			return nil, err
		}
		alt, err := s.freePort(p)
		if err != nil {
			return nil, err
		}
		st.Port, st.AltPort = p, alt
	}
	if err := createAccount(st); err != nil {
		return nil, err
	}
	undo := func(err error) (*api.Site, error) {
		removeUnits(st)
		removeAccount(st)
		delete(s.sites, st.Name)
		return nil, err
	}
	if st.HasService() {
		if err := writeAtomic(envFile(st), envFileContent(nil), 0o600); err != nil {
			return undo(err)
		}
		if _, err := writeUnits(st); err != nil {
			return undo(err)
		}
	}
	s.sites[st.Name] = st
	if st.Repo != "" {
		keyFor(st)
	}
	if err := applyCaddy(s.list(), s.panel); err != nil {
		return undo(err)
	}
	if err := s.save(); err != nil {
		return undo(err)
	}
	c := *st
	return &c, nil
}

func (s *Server) updateSite(w http.ResponseWriter, r *http.Request) {
	var in api.Site
	if err := decode(r, &in); err != nil {
		reply(w, nil, err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.sites[r.PathValue("name")]
	if !ok {
		reply(w, nil, errNotFound)
		return
	}
	st := *old // name, type, port, created stay as they are
	st.Domains, st.Runtime, st.StartCmd, st.InstallCmd = in.Domains, in.Runtime, in.StartCmd, in.InstallCmd
	st.Upstream, st.PublicDir, st.SPA, st.MemoryMB = in.Upstream, in.PublicDir, in.SPA, in.MemoryMB
	st.ZeroDowntime, st.HealthPath, st.Repo, st.Branch = in.ZeroDowntime, in.HealthPath, in.Repo, in.Branch
	st.AutoDeploy, st.WAF = in.AutoDeploy, in.WAF
	if err := st.Normalize(); err != nil {
		reply(w, nil, err)
		return
	}
	if st.WAF != "" && old.WAF == "" && !wafAvailable() {
		reply(w, nil, errNoWAF)
		return
	}
	if st.HasService() && st.Runtime != old.Runtime {
		if err := runtimeReady(st.Runtime); err != nil {
			reply(w, nil, err)
			return
		}
	}
	for _, d := range st.Domains {
		if o := s.domainOwner(d, st.Name); o != "" {
			reply(w, nil, fmt.Errorf("%s is already used by site %s", d, o))
			return
		}
	}
	s.sites[st.Name] = &st
	if err := applyCaddy(s.list(), s.panel); err != nil {
		s.sites[st.Name] = old
		reply(w, nil, err)
		return
	}
	if st.HasService() {
		changed, err := writeUnits(&st)
		if err != nil {
			reply(w, nil, err)
			return
		}
		if changed {
			s.restartLater(st.Name)
		}
	}
	if st.Repo != "" {
		keyFor(&st)
	}
	reply(w, st, s.save())
}

func (s *Server) deleteSite(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	defer s.lockSite(name)()
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.sites[name]
	if !ok {
		reply(w, nil, errNotFound)
		return
	}
	removeUnits(st)
	os.RemoveAll(filepath.Join(StateDir, "logs", name))
	delete(s.sites, name)
	delete(s.env, name)
	err := errors.Join(applyCaddy(s.list(), s.panel), s.save(), removeAccount(st))
	reply(w, map[string]bool{"deleted": true}, err)
}

func (s *Server) restart(w http.ResponseWriter, r *http.Request) {
	st, err := s.site(r.PathValue("name"))
	if err == nil && !st.HasService() {
		err = errors.New("static and proxy sites have no process to restart")
	}
	if err == nil {
		defer s.lockSite(st.Name)()
		var buf strings.Builder
		if err = s.restartSite(st.Name, &buf); err != nil {
			err = fmt.Errorf("%v\n%s", err, buf.String())
		}
	}
	reply(w, map[string]bool{"ok": err == nil}, err)
}

func (s *Server) getEnv(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.mu.Lock()
	_, ok := s.sites[name]
	env := s.env[name]
	s.mu.Unlock()
	if !ok {
		reply(w, nil, errNotFound)
		return
	}
	if env == nil {
		env = map[string]string{}
	}
	reply(w, env, nil)
}

func (s *Server) putEnv(w http.ResponseWriter, r *http.Request) {
	var env map[string]string
	if err := decode(r, &env); err != nil {
		reply(w, nil, err)
		return
	}
	if err := api.ValidateEnv(env); err != nil {
		reply(w, nil, err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.sites[r.PathValue("name")]
	if !ok {
		reply(w, nil, errNotFound)
		return
	}
	s.env[st.Name] = env
	if err := s.save(); err != nil {
		reply(w, nil, err)
		return
	}
	var err error
	if st.HasService() {
		if err = writeAtomic(envFile(st), envFileContent(env), 0o600); err == nil {
			s.restartLater(st.Name)
		}
	}
	reply(w, map[string]bool{"ok": err == nil}, err)
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	st, err := s.site(r.PathValue("name"))
	if err != nil {
		reply(w, nil, err)
		return
	}
	if !st.HasService() {
		w.Write([]byte("Static and proxy sites have no process logs.\n"))
		return
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	n = min(max(n, 1), 2000)
	if r.URL.Query().Get("n") == "" {
		n = 200
	}
	out, _ := execOutput("journalctl", "-u", unitFor(&st, "a"), "-u", unitFor(&st, "b"), "-n", strconv.Itoa(n), "--no-pager", "-o", "short-iso")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write(out)
}

// restartLater restarts a site in the background (blue-green if the site
// has zero-downtime on), so a settings save doesn't wait for the drain.
func (s *Server) restartLater(name string) {
	go func() {
		defer s.lockSite(name)()
		if err := s.restartSite(name, io.Discard); err != nil {
			s.event(name, false, "Restart failed: %v", err)
		}
	}()
}
