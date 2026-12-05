// Package web is gripen-web: the HTTPS panel. It runs as the unprivileged
// gripen user and can only ask gripen-root for the fixed set of operations
// root exposes.
package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gripen/internal/api"
)

type Config struct {
	Listen      string // direct HTTPS; empty for none
	ProxySocket string // plain HTTP for Caddy; only caddy can connect
	StateDir    string
	Socket      string
}

type Server struct {
	cfg     Config
	root    *api.Client
	store   *store
	sess    *sessions
	lim     *limiter
	stats   *stats
	certPin string

	alerts     *alerter
	usageMu    sync.Mutex
	usage      map[string]*siteUse
	gtokMu     sync.Mutex
	gtok       gToken
	backupBusy sync.Mutex
}

func Run(cfg Config) error {
	certFile, keyFile, err := EnsureCert(cfg.StateDir)
	if err != nil {
		return err
	}
	pin, err := CertPin(certFile)
	if err != nil {
		return err
	}
	st, err := openStore(cfg.StateDir)
	if err != nil {
		return err
	}
	s := &Server{
		cfg: cfg, root: api.NewClient(cfg.Socket), store: st, certPin: pin,
		sess: &sessions{m: map[string]*session{}}, lim: &limiter{m: map[string]*strike{}},
		stats: newStats(), alerts: newAlerter(st), usage: map[string]*siteUse{},
	}
	go s.stats.run()
	go s.monitor()
	go s.backupScheduler()
	h := s.routes()
	newSrv := func() *http.Server {
		return &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    64 << 10,
			TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
			ErrorLog:          log.New(quietTLS{}, "", 0),
		}
	}
	errc := make(chan error, 2)
	if cfg.ProxySocket != "" {
		os.Remove(cfg.ProxySocket)
		l, err := net.Listen("unix", cfg.ProxySocket)
		if err != nil {
			return err
		}
		os.Chmod(cfg.ProxySocket, 0o660) // the directory admits only the gripen group (gripen + caddy)
		ps := newSrv()
		ps.ConnContext = func(ctx context.Context, _ net.Conn) context.Context { return context.WithValue(ctx, viaProxy{}, true) }
		log.Printf("gripen-web listening for Caddy on %s", cfg.ProxySocket)
		go func() { errc <- ps.Serve(l) }()
	}
	if cfg.Listen != "" {
		ds := newSrv()
		ds.Addr = cfg.Listen
		log.Printf("gripen-web listening on https://%s (cert sha256 %s)", cfg.Listen, pin)
		go func() { errc <- ds.ListenAndServeTLS(certFile, keyFile) }()
	}
	if cfg.ProxySocket == "" && cfg.Listen == "" {
		return errors.New("nothing to listen on")
	}
	return <-errc
}

// viaProxy marks requests that came through Caddy's socket, whose
// X-Real-IP Caddy sets from the real client address.
type viaProxy struct{}

// quietTLS drops the handshake noise every internet-facing port collects.
type quietTLS struct{}

func (quietTLS) Write(p []byte) (int, error) {
	if !strings.Contains(string(p), "TLS handshake error") {
		log.Print(string(p))
	}
	return len(p), nil
}

// Base is where the panel lives, behind Caddy and on the direct port alike.
const Base = api.PanelPath

func (s *Server) routes() http.Handler {
	outer := http.NewServeMux()
	outer.Handle(Base+"/", http.StripPrefix(Base, s.panelMux()))
	outer.Handle("/{$}", http.RedirectHandler(Base+"/", http.StatusFound))
	outer.Handle(Base, http.RedirectHandler(Base+"/", http.StatusFound))
	// CrossOriginProtection rejects cross-site non-GET requests (Sec-Fetch-Site
	// / Origin). Together with SameSite=Strict cookies this is the CSRF defence.
	return securityHeaders(http.NewCrossOriginProtection().Handler(outer))
}

func (s *Server) panelMux() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /assets/", assets())
	mux.Handle("GET /logo.svg", assets())
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /setup", s.setupPage)
	mux.HandleFunc("POST /setup", s.setup)

	a := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.authed(h)) }
	a("POST /logout", s.logout)
	a("GET /{$}", s.dashboard)
	a("GET /sites/new", s.newSitePage)
	a("POST /sites", s.createSite)
	a("GET /sites/{name}", s.sitePage)
	a("GET /sites/{name}/releases", s.releasesFrag)
	a("GET /sites/{name}/logs", s.logsFrag)
	a("POST /sites/{name}/deploy", s.deploy)
	a("POST /sites/{name}/rollback", s.rollback)
	a("POST /sites/{name}/restart", s.restart)
	a("POST /sites/{name}/env", s.saveEnv)
	a("POST /sites/{name}/settings", s.saveSettings)
	a("POST /sites/{name}/delete", s.deleteSite)
	a("POST /sites/{name}/token", s.newToken)
	a("POST /sites/{name}/build", s.build)
	a("POST /sites/{name}/schedule", s.schedule)
	a("POST /sites/{name}/schedule/cancel", s.cancelSchedule)
	a("GET /sites/{name}/activity", s.activityFrag)
	a("GET /sites/{name}/releases/{id}/log", s.releaseLog)
	a("POST /sites/{name}/hook", s.newHook)
	a("GET /security", s.securityPage)
	a("POST /security/install/{op}", s.securityOp)
	a("POST /security/unban", s.unban)
	a("GET /dns-check", s.dnsCheck)
	a("GET /runtimes", s.runtimesPage)
	a("POST /runtimes/{name}", s.installRuntime)
	a("GET /account", s.accountPage)
	a("POST /account/password", s.changePassword)
	a("GET /settings", s.settingsPage)
	a("POST /settings/address", s.savePanel)
	a("POST /engines/{engine}/{action}", s.engineAction)
	a("POST /settings/alerts", s.saveAlerts)
	a("POST /settings/alerts/test", s.testAlert)
	a("POST /settings/update/check", s.checkUpdate)
	a("POST /settings/update", s.doUpdate)
	a("POST /security/firewall", s.saveFirewall)
	a("POST /security/firewall/confirm", s.confirmFirewall)
	a("POST /security/cloudflare", s.saveCloudflare)
	a("GET /backups", s.backupsPage)
	a("POST /backups/settings", s.saveBackupSettings)
	a("POST /backups/connect", s.connectDrive)
	a("POST /backups/disconnect", s.disconnectDrive)
	a("POST /backups/run", s.backupNow)
	a("POST /backups/key", s.showBackupKey)
	a("GET /sites/{name}/backup/download", s.downloadBackup)
	a("POST /sites/{name}/restore", s.restoreBackup)
	a("GET /databases", s.databasesPage)
	a("POST /databases", s.createDatabase)
	a("POST /databases/install/{engine}", s.installEngine)
	a("GET /databases/sqlite-files", s.sqliteFilesFrag)
	a("GET /databases/{engine}/{name}", s.browsePage)
	a("POST /databases/{engine}/{name}/query", s.queryFrag)
	a("GET /databases/{engine}/{name}/export", s.exportDB)
	a("POST /databases/{engine}/{name}/import", s.importDB)
	a("POST /databases/{engine}/{name}/delete", s.dropDatabase)

	// Deploy-token API for the CLI. No cookies, so no CSRF exposure.
	mux.Handle("GET /api/sites/{name}", s.tokenAuth(s.apiSite))
	mux.Handle("POST /api/sites/{name}/deploy", s.tokenAuth(s.apiDeploy))
	mux.Handle("POST /api/sites/{name}/rollback", s.tokenAuth(s.apiRollback))
	mux.Handle("GET /api/sites/{name}/logs", s.tokenAuth(s.apiLogs))
	mux.Handle("POST /api/sites/{name}/build", s.tokenAuth(s.apiBuild))
	mux.Handle("DELETE /api/sites/{name}/schedule", s.tokenAuth(s.apiCancel))

	// GitHub push webhooks, authenticated by HMAC signature.
	mux.HandleFunc("POST /hooks/github/{name}", s.githubHook)

	return mux
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
		hd.Set("Strict-Transport-Security", "max-age=31536000")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin") // sandboxed site pages can't embed panel responses
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if !strings.HasPrefix(r.URL.Path, Base+"/assets/") && r.URL.Path != Base+"/logo.svg" {
			hd.Set("Cache-Control", "no-store")
		}
		h.ServeHTTP(w, r)
	})
}

// --- sessions ---

const (
	cookieName  = "__Secure-gripen" // __Host- would force Path=/
	idleTimeout = 30 * time.Minute
	maxAge      = 12 * time.Hour
)

type session struct {
	user          string
	created, seen time.Time
	flash         string
}

type sessions struct {
	mu sync.Mutex
	m  map[string]*session
}

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (ss *sessions) start(w http.ResponseWriter, user string) {
	tok := randToken(32)
	now := time.Now()
	ss.mu.Lock()
	ss.m[tok] = &session{user: user, created: now, seen: now}
	ss.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: Base, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// get finds the session among every cookie of our name: a site served on the
// panel's host can set a same-named cookie with a narrower path, which the
// browser sends first. Such a cookie never names a live session, so it is
// skipped instead of shadowing the real one.
func (ss *sessions) get(r *http.Request) *session {
	cs := r.CookiesNamed(cookieName)
	if len(cs) == 0 {
		return nil
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	now := time.Now()
	for k, s := range ss.m { // sweep; ponytail: O(n) per request, fine for a handful of admins
		if now.Sub(s.seen) > idleTimeout || now.Sub(s.created) > maxAge {
			delete(ss.m, k)
		}
	}
	for _, c := range cs {
		if s := ss.m[c.Value]; s != nil {
			s.seen = now
			return s
		}
	}
	return nil
}

func (ss *sessions) end(w http.ResponseWriter, r *http.Request) {
	ss.mu.Lock()
	for _, c := range r.CookiesNamed(cookieName) {
		delete(ss.m, c.Value)
	}
	ss.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: Base, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func (ss *sessions) endAll() {
	ss.mu.Lock()
	clear(ss.m)
	ss.mu.Unlock()
}

type ctxKey struct{}

func (s *Server) authed(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := s.sess.get(r)
		if sess == nil {
			if wantsJSON(r) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "signed out"})
				return
			}
			http.Redirect(w, r, Base+"/login", http.StatusSeeOther)
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess)))
	})
}

func current(r *http.Request) *session {
	s, _ := r.Context().Value(ctxKey{}).(*session)
	return s
}

// --- brute-force limiter ---

const (
	maxStrikes = 5
	strikeTTL  = 15 * time.Minute
)

type strike struct {
	n     int
	first time.Time
}

type limiter struct {
	mu   sync.Mutex
	m    map[string]*strike
	totp strike // wrong authenticator codes after a correct password, any source
}

// maxTOTPFails wrong codes behind a correct password, from anywhere, lock
// sign-in for strikeTTL: someone has the password and is guessing codes.
const maxTOTPFails = 10

// limitKey groups IPv6 clients by /64, which is what one host usually gets.
func limitKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Unmap().Is4() {
		return ip
	}
	p, _ := a.Prefix(64)
	return p.String()
}

func clientIP(r *http.Request) string {
	if r.Context().Value(viaProxy{}) != nil {
		if ip := net.ParseIP(r.Header.Get("X-Real-IP")); ip != nil {
			return ip.String()
		}
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// blockedLocked must be called with l.mu held.
func (l *limiter) blockedLocked(k string) bool {
	st := l.m[k]
	if st != nil && time.Since(st.first) > strikeTTL {
		delete(l.m, k)
		return false
	}
	return st != nil && st.n >= maxStrikes
}

func (l *limiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.blockedLocked(limitKey(ip))
}

// countLocked adds a strike; call with l.mu held.
func (l *limiter) countLocked(k string) {
	if len(l.m) > 10000 { // under a distributed attack: drop what's expired, then what isn't blocking
		for key, st := range l.m {
			if time.Since(st.first) > strikeTTL || st.n < maxStrikes {
				delete(l.m, key)
			}
		}
	}
	st := l.m[k]
	if st == nil {
		st = &strike{first: time.Now()}
		l.m[k] = st
	}
	st.n++
}

// take reserves a password attempt. It counts up front, so a burst of
// parallel requests can't all pass the check while bcrypt is still busy;
// a successful sign-in calls reset.
func (l *limiter) take(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := limitKey(ip)
	if l.blockedLocked(k) {
		return false
	}
	l.countLocked(k)
	return true
}

// note logs a failure already counted by take. The log line is what
// fail2ban matches.
func (l *limiter) note(ip, what string) { log.Printf("auth failure: %s from %s", what, ip) }

// fail logs and counts a failure (for checks that don't use take).
func (l *limiter) fail(ip, what string) {
	l.note(ip, what)
	l.mu.Lock()
	l.countLocked(limitKey(ip))
	l.mu.Unlock()
}

func (l *limiter) reset(ip string) {
	l.mu.Lock()
	delete(l.m, limitKey(ip))
	l.mu.Unlock()
}

// totpLocked says whether code checks are suspended; totpFail counts one
// wrong code after a correct password and reports whether that locked it.
func (l *limiter) totpLocked() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.totp.first) > strikeTTL {
		l.totp = strike{}
	}
	return l.totp.n >= maxTOTPFails
}

func (l *limiter) totpFail() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.totp.n == 0 || time.Since(l.totp.first) > strikeTTL {
		l.totp = strike{first: time.Now()}
	}
	l.totp.n++
	return l.totp.n == maxTOTPFails
}

func (l *limiter) totpReset() {
	l.mu.Lock()
	l.totp = strike{}
	l.mu.Unlock()
}

// --- TLS ---

// EnsureCert creates a self-signed ECDSA certificate for the panel if none
// exists. Clients pin its SHA-256 fingerprint.
func EnsureCert(dir string) (certFile, keyFile string, err error) {
	tdir := filepath.Join(dir, "tls")
	certFile, keyFile = filepath.Join(tdir, "cert.pem"), filepath.Join(tdir, "key.pem")
	if _, err := os.Stat(certFile); err == nil {
		return certFile, keyFile, nil
	}
	if err := os.MkdirAll(tdir, 0o700); err != nil {
		return "", "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	host, _ := os.Hostname()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "gripen panel " + host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(5, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", host},
		IPAddresses:  append(PublicIPs(), net.IPv4(127, 0, 0, 1), net.IPv6loopback),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return "", "", err
	}
	return certFile, keyFile, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

// CertPin is the hex SHA-256 of the certificate's DER bytes.
func CertPin(certFile string) (string, error) {
	b, err := os.ReadFile(certFile)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", errors.New("bad certificate PEM")
	}
	sum := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

// PublicIPs returns this host's globally routable addresses.
func PublicIPs() []net.IP {
	addrs, _ := net.InterfaceAddrs()
	var out []net.IP
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if ok && ipn.IP.IsGlobalUnicast() && !ipn.IP.IsPrivate() {
			out = append(out, ipn.IP)
		}
	}
	return out
}
