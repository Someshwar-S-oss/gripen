package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	"rsc.io/qr"
)

// --- persistent state (users, deploy tokens) ---

type Admin struct {
	Name     string `json:"name"`
	Hash     string `json:"hash"`
	TOTP     string `json:"totp"`
	TOTPLast int64  `json:"totp_last"` // last accepted time step, blocks code replay
}

type Token struct {
	Site    string    `json:"site"`
	Hash    string    `json:"hash"` // sha256 of the token; the token itself is shown once
	Created time.Time `json:"created"`
}

type webState struct {
	Admin  *Admin            `json:"admin,omitempty"`
	Tokens []Token           `json:"tokens,omitempty"`
	Hooks  map[string]string `json:"hooks,omitempty"` // site -> GitHub webhook secret
	Alerts AlertConfig       `json:"alerts,omitempty"`
	Backup BackupConfig      `json:"backup,omitempty"`
}

type store struct {
	mu    sync.Mutex
	dir   string
	st    webState
	dummy []byte // bcrypt hash compared against when the username is wrong
}

func openStore(dir string) (*store, error) {
	s := &store{dir: dir}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err == nil {
		err = json.Unmarshal(b, &s.st)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	s.dummy, _ = bcrypt.GenerateFromPassword([]byte(randToken(8)), bcryptCost)
	return s, nil
}

// save must be called with s.mu held.
func (s *store) save() error {
	b, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "state.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, "state.json"))
}

// ResetAdmin removes the admin account and writes a fresh setup token.
// Used by `gripen admin-reset` (run as root; caller fixes ownership).
func ResetAdmin(dir string) (string, error) {
	s, err := openStore(dir)
	if err != nil {
		return "", err
	}
	s.st.Admin = nil
	if err := s.save(); err != nil {
		return "", err
	}
	return NewSetupToken(dir)
}

func HasAdmin(dir string) bool {
	s, err := openStore(dir)
	return err == nil && s.st.Admin != nil
}

func NewSetupToken(dir string) (string, error) {
	tok := randToken(16)
	return tok, os.WriteFile(filepath.Join(dir, "setup-token"), []byte(tok), 0o600)
}

// --- TOTP (RFC 6238, SHA-1, 6 digits, 30 s) ---

func newTOTPSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}

func totpCode(key []byte, step int64) string {
	m := hmac.New(sha1.New, key)
	binary.Write(m, binary.BigEndian, step)
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// totpCheck accepts the current step ±1 if it is newer than last.
func totpCheck(secret, code string, last int64, now time.Time) (int64, bool) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secret))
	code = strings.ReplaceAll(code, " ", "")
	if err != nil || len(code) != 6 {
		return 0, false
	}
	t := now.Unix() / 30
	for _, step := range []int64{t - 1, t, t + 1} {
		if step > last && subtle.ConstantTimeCompare([]byte(totpCode(key, step)), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

func qrDataURI(text string) string {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(c.PNG())
}

// --- handlers ---

const bcryptCost = 12

var (
	reUser   = regexp.MustCompile(`^[a-z][a-z0-9_.-]{1,31}$`)
	hashSema = make(chan struct{}, 2) // bcrypt is ~250ms of CPU; bound it on 1 vCPU
)

func checkPassword(hash []byte, pw string) bool {
	hashSema <- struct{}{}
	defer func() { <-hashSema }()
	return bcrypt.CompareHashAndPassword(hash, []byte(pw)) == nil
}

func validPassword(pw, confirm string) error {
	switch {
	case len(pw) < 12:
		return errors.New("password must be at least 12 characters")
	case len(pw) > 72:
		return errors.New("password must be at most 72 bytes")
	case pw != confirm:
		return errors.New("passwords do not match")
	}
	return nil
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.sess.get(r) != nil {
		http.Redirect(w, r, Base+"/", http.StatusSeeOther)
		return
	}
	s.store.mu.Lock()
	setUp := s.store.st.Admin != nil
	s.store.mu.Unlock()
	s.render(w, r, "login", "Sign in", map[string]any{"SetUp": setUp})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	fail := func(msg string) {
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, r, "login", "Sign in", map[string]any{"SetUp": true, "Error": msg, "Name": r.PostFormValue("name")})
	}
	if !s.lim.take(ip) {
		fail("Too many failed attempts. Try again in 15 minutes.")
		return
	}
	name, pw, code := r.PostFormValue("name"), r.PostFormValue("password"), r.PostFormValue("code")
	s.store.mu.Lock()
	adm := s.store.st.Admin
	var hash []byte
	if adm != nil && subtle.ConstantTimeCompare([]byte(adm.Name), []byte(name)) == 1 {
		hash = []byte(adm.Hash)
	} else {
		hash, adm = s.store.dummy, nil
	}
	s.store.mu.Unlock()
	pwOK := checkPassword(hash, pw)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if !pwOK || adm == nil {
		s.lim.note(ip, "bad password for "+fmt.Sprintf("%q", name))
		fail("Wrong username, password or code.")
		return
	}
	if s.lim.totpLocked() {
		s.lim.note(ip, "TOTP checks locked for "+fmt.Sprintf("%q", name))
		fail("Too many failed attempts. Try again in 15 minutes.")
		return
	}
	step, ok := totpCheck(adm.TOTP, code, adm.TOTPLast, time.Now())
	if !ok {
		s.lim.note(ip, "bad TOTP code for "+fmt.Sprintf("%q", name))
		if s.lim.totpFail() {
			s.alerts.alert("totp-lock", time.Hour, "⚠ Sign-in locked: wrong authenticator codes after a correct password",
				fmt.Sprintf("%d wrong codes were sent with the correct password, most recently from %s. Sign-in is locked for 15 minutes. If this wasn't you, change your password.", maxTOTPFails, ip))
		}
		fail("Wrong username, password or code.")
		return
	}
	adm.TOTPLast = step
	s.store.save()
	s.lim.reset(ip)
	s.lim.totpReset()
	s.sess.start(w, adm.Name)
	http.Redirect(w, r, Base+"/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.sess.end(w, r)
	http.Redirect(w, r, Base+"/login", http.StatusSeeOther)
}

// setupToken returns the one-time setup token, or "" once an admin exists.
func (s *Server) setupToken() string {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if s.store.st.Admin != nil {
		return ""
	}
	b, _ := os.ReadFile(filepath.Join(s.cfg.StateDir, "setup-token"))
	return strings.TrimSpace(string(b))
}

func (s *Server) setupPage(w http.ResponseWriter, r *http.Request) {
	tok := s.setupToken()
	if tok == "" {
		http.Redirect(w, r, Base+"/login", http.StatusSeeOther)
		return
	}
	given := r.URL.Query().Get("token")
	if subtle.ConstantTimeCompare([]byte(tok), []byte(given)) != 1 {
		s.render(w, r, "setup", "Set up Gripen", map[string]any{"BadToken": true})
		return
	}
	s.renderSetup(w, r, given, newTOTPSecret(), "admin", "")
}

func (s *Server) renderSetup(w http.ResponseWriter, r *http.Request, tok, secret, name, errMsg string) {
	host, _ := os.Hostname()
	uri := fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=Gripen", url.PathEscape("Gripen:"+host), secret)
	s.render(w, r, "setup", "Set up Gripen", map[string]any{
		"Token": tok, "Secret": secret, "QR": qrDataURI(uri), "Name": name, "Error": errMsg,
	})
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	tok, given := s.setupToken(), r.PostFormValue("token")
	if tok == "" || s.lim.blocked(ip) || subtle.ConstantTimeCompare([]byte(tok), []byte(given)) != 1 {
		s.lim.fail(ip, "bad setup token")
		http.Error(w, "invalid or expired setup link", http.StatusForbidden)
		return
	}
	name, pw, secret := r.PostFormValue("name"), r.PostFormValue("password"), r.PostFormValue("secret")
	retry := func(msg string) { s.renderSetup(w, r, given, secret, name, msg) }
	if !reUser.MatchString(name) {
		retry("Username: 2-32 lowercase letters, digits, dot, dash or underscore.")
		return
	}
	if err := validPassword(pw, r.PostFormValue("confirm")); err != nil {
		retry(err.Error())
		return
	}
	step, ok := totpCheck(secret, r.PostFormValue("code"), 0, time.Now())
	if !ok {
		retry("That code didn't match. Check the time on your phone and try the next code.")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		retry(err.Error())
		return
	}
	s.store.mu.Lock()
	if s.store.st.Admin != nil {
		s.store.mu.Unlock()
		http.Error(w, "already set up", http.StatusConflict)
		return
	}
	s.store.st.Admin = &Admin{Name: name, Hash: string(hash), TOTP: secret, TOTPLast: step}
	err = s.store.save()
	s.store.mu.Unlock()
	if err != nil {
		retry(err.Error())
		return
	}
	os.Remove(filepath.Join(s.cfg.StateDir, "setup-token"))
	log.Printf("admin account %q created from %s", name, ip)
	s.sess.start(w, name)
	http.Redirect(w, r, Base+"/", http.StatusSeeOther)
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "account", "Account", map[string]any{"Pin": s.certPin})
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	sess := current(r)
	fail := func(msg string) {
		s.render(w, r, "account", "Account", map[string]any{"Pin": s.certPin, "Error": msg})
	}
	if !s.lim.take(ip) {
		fail("Too many failed attempts. Try again in 15 minutes.")
		return
	}
	s.store.mu.Lock()
	hash := []byte(s.store.st.Admin.Hash)
	s.store.mu.Unlock()
	if !checkPassword(hash, r.PostFormValue("current")) {
		s.lim.note(ip, "bad current password on password change")
		fail("Current password is wrong.")
		return
	}
	pw := r.PostFormValue("password")
	if err := validPassword(pw, r.PostFormValue("confirm")); err != nil {
		fail(err.Error())
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		fail(err.Error())
		return
	}
	s.store.mu.Lock()
	adm := s.store.st.Admin
	step, ok := totpCheck(adm.TOTP, r.PostFormValue("code"), adm.TOTPLast, time.Now())
	if ok {
		adm.Hash, adm.TOTPLast = string(newHash), step
		err = s.store.save()
	}
	s.store.mu.Unlock()
	if !ok {
		s.lim.note(ip, "bad TOTP code on password change")
		fail("Authenticator code is wrong.")
		return
	}
	if err != nil {
		fail(err.Error())
		return
	}
	s.lim.reset(ip)
	s.sess.endAll() // sign out every other browser
	s.sess.start(w, sess.user)
	s.flash(w, r, "Password changed. Other sessions were signed out.")
	http.Redirect(w, r, Base+"/account", http.StatusSeeOther)
}

// --- deploy tokens ---

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

// issueToken creates (or replaces) the single deploy token for a site.
func (s *Server) issueToken(site string) (string, error) {
	tok := "gpn_" + randToken(24)
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	s.dropTokens(site)
	s.store.st.Tokens = append(s.store.st.Tokens, Token{Site: site, Hash: hashToken(tok), Created: time.Now().UTC()})
	return tok, s.store.save()
}

// dropTokens must be called with store.mu held.
func (s *Server) dropTokens(site string) {
	toks := s.store.st.Tokens[:0]
	for _, t := range s.store.st.Tokens {
		if t.Site != site {
			toks = append(toks, t)
		}
	}
	s.store.st.Tokens = toks
}

func (s *Server) tokenFor(site string) *Token {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	for _, t := range s.store.st.Tokens {
		if t.Site == site {
			c := t
			return &c
		}
	}
	return nil
}

func (s *Server) tokenAuth(h func(http.ResponseWriter, *http.Request, string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		if s.lim.blocked(ip) {
			http.Error(w, "too many failed attempts", http.StatusTooManyRequests)
			return
		}
		tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		h256 := hashToken(tok)
		site := r.PathValue("name")
		ok := false
		s.store.mu.Lock()
		for _, t := range s.store.st.Tokens {
			if t.Site == site && subtle.ConstantTimeCompare([]byte(t.Hash), []byte(h256)) == 1 {
				ok = true
			}
		}
		s.store.mu.Unlock()
		if !ok {
			s.lim.fail(ip, "bad deploy token for site "+fmt.Sprintf("%q", site))
			http.Error(w, "invalid token for this site", http.StatusUnauthorized)
			return
		}
		h(w, r, site)
	})
}
