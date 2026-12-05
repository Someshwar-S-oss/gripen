package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"io/fs"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"gripen/internal/api"
)

func TestTOTP(t *testing.T) {
	// RFC 6238 appendix B, SHA-1 seed, truncated to 6 digits.
	key := []byte("12345678901234567890")
	for step, want := range map[int64]string{59 / 30: "287082", 1111111109 / 30: "081804", 2000000000 / 30: "279037"} {
		if got := totpCode(key, step); got != want {
			t.Errorf("step %d: got %s want %s", step, got, want)
		}
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key)
	now := time.Unix(1111111109, 0)
	step, ok := totpCheck(secret, "081 804", 0, now)
	if !ok {
		t.Fatal("valid code rejected")
	}
	if _, ok := totpCheck(secret, "081804", step, now); ok {
		t.Fatal("replayed code accepted")
	}
	if _, ok := totpCheck(secret, "000000", 0, now); ok {
		t.Fatal("wrong code accepted")
	}
}

// The embedded UI is served precompressed and immutable; page URLs get the
// shell for browsers and 401 JSON for a signed-out app.
func TestUI(t *testing.T) {
	h := (&Server{}).routes()
	js, _ := fs.Glob(uiDist, "assets/*.js")
	if len(js) != 1 {
		t.Fatalf("want one built script, got %v (run npm run build in internal/web/ui)", js)
	}
	req := httptest.NewRequest("GET", "/admin/"+js[0], nil)
	req.Header.Set("Accept-Encoding", "gzip, br")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Content-Encoding") != "br" || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") ||
		!strings.HasPrefix(rec.Header().Get("Content-Type"), "text/javascript") {
		t.Errorf("asset: %d %v", rec.Code, rec.Header())
	}
	req = httptest.NewRequest("GET", "/admin/sites/x", nil)
	req.Header.Set("Accept", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Errorf("signed-out JSON: %d", rec.Code)
	}
	for _, p := range []string{"/admin/index.html", "/admin/assets/" + strings.TrimPrefix(js[0], "assets/") + ".br"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code == 200 {
			t.Errorf("GET %s served directly", p)
		}
	}
}

func TestGoLiveQuery(t *testing.T) {
	form := map[string]string{"golive": "schedule", "at": "2026-12-24T03:00:00.000Z"}
	q, _, err := goLiveQuery(func(k string) string { return form[k] })
	if err != nil || q != "?at=2026-12-24T03%3A00%3A00Z" {
		t.Fatal(q, err)
	}
	form = map[string]string{"golive": "schedule", "at_local": "2026-12-24T03:00"}
	if q, _, err = goLiveQuery(func(k string) string { return form[k] }); err != nil || q != "?at=2026-12-24T03%3A00%3A00Z" {
		t.Fatal(q, err)
	}
	if _, _, err = goLiveQuery(func(k string) string { return map[string]string{"golive": "schedule"}[k] }); err == nil {
		t.Fatal("schedule without a time accepted")
	}
	if got := apiGoLive(url.Values{"at": {"x"}, "evil": {"1"}}); got != "?at=x" {
		t.Fatal(got)
	}
}

func TestGithubHookSignature(t *testing.T) {
	s := &Server{store: &store{st: webState{Hooks: map[string]string{"api": "sekret"}}}}
	body := `{"ref":"refs/heads/main"}`
	for sig, want := range map[string]int{"sha256=00": 401, "": 401} {
		req := httptest.NewRequest("POST", "/hooks/github/api", strings.NewReader(body))
		req.SetPathValue("name", "api")
		req.Header.Set("X-Hub-Signature-256", sig)
		req.Header.Set("X-GitHub-Event", "ping")
		w := httptest.NewRecorder()
		s.githubHook(w, req)
		if w.Code != want {
			t.Errorf("sig %q: got %d", sig, w.Code)
		}
	}
	mac := hmac.New(sha256.New, []byte("sekret"))
	mac.Write([]byte(body))
	req := httptest.NewRequest("POST", "/hooks/github/api", strings.NewReader(body))
	req.SetPathValue("name", "api")
	req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("X-GitHub-Event", "ping")
	w := httptest.NewRecorder()
	s.githubHook(w, req)
	if w.Code != 200 {
		t.Errorf("valid signature: got %d", w.Code)
	}
}

// Overlapping patterns make ServeMux panic at startup, so build the router.
func TestRoutes(t *testing.T) {
	s := &Server{}
	h := s.routes()
	for path, want := range map[string]int{"/": 302, "/admin": 302, "/admin/": 303, "/admin/logo.svg": 200, "/elsewhere": 404} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want {
			t.Errorf("GET %s: %d, want %d", path, rec.Code, want)
		}
	}
}

func TestLimiter(t *testing.T) {
	l := &limiter{m: map[string]*strike{}}
	// Attempts are counted when taken, so a parallel burst stops at the limit.
	n := 0
	for range 20 {
		if l.take("203.0.113.9") {
			n++
		}
	}
	if n != maxStrikes {
		t.Errorf("burst got %d attempts, want %d", n, maxStrikes)
	}
	// One /64 is one client.
	for i := range maxStrikes {
		l.fail("2001:db8:1:2::"+strconv.Itoa(i+1), "test")
	}
	if !l.blocked("2001:db8:1:2:ffff::1") || l.blocked("2001:db8:1:3::1") {
		t.Error("IPv6 should be limited per /64")
	}
	for i := range maxTOTPFails - 1 {
		if l.totpFail() {
			t.Fatalf("locked after %d wrong codes", i+1)
		}
	}
	if !l.totpFail() || !l.totpLocked() {
		t.Error("TOTP checks should lock after maxTOTPFails wrong codes")
	}
}

// A site on the panel's host can set a same-named cookie with a narrower
// path; the browser sends it first. It must not shadow the real session.
func TestSessionCookieShadowing(t *testing.T) {
	ss := &sessions{m: map[string]*session{}}
	rec := httptest.NewRecorder()
	ss.start(rec, "admin")
	real := rec.Result().Cookies()[0].Value
	r := httptest.NewRequest("GET", "/admin/", nil)
	r.Header.Set("Cookie", cookieName+"=planted; "+cookieName+"="+real)
	if s := ss.get(r); s == nil || s.user != "admin" {
		t.Fatal("planted cookie shadowed the real session")
	}
}

// The DB console parses the clients' own output formats.
func TestDBOutput(t *testing.T) {
	x := `<?xml version="1.0"?>
<resultset statement="SELECT 1" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <row>
	<field name="id">1</field>
	<field name="note" xsi:nil="true" />
  </row>
  <row>
	<field name="id">2</field>
	<field name="note">a &lt;b&gt;, "c"</field>
  </row>
</resultset>
`
	res, err := parseMariaXML(strings.NewReader(x), 500)
	if err != nil || strings.Join(res.Columns, ",") != "id,note" || len(res.Rows) != 2 || res.Rows[0][1] != nil || *res.Rows[1][1] != `a <b>, "c"` {
		t.Fatalf("xml: %+v %v", res, err)
	}
	if res, _ := parseMariaXML(strings.NewReader(x), 1); !res.Truncated || len(res.Rows) != 1 {
		t.Errorf("xml truncation: %+v", res)
	}
	empty, _ := parseMariaXML(strings.NewReader(`<resultset statement="x"></resultset>`), 500)
	if empty.Columns == nil || len(empty.Rows) != 0 {
		t.Errorf("empty result: %+v", empty)
	}
	n := "NULL-ab"
	res, err = parseCSV(strings.NewReader("id,note\n1,NULL-ab\n2,\"x,\"\"y\"\"\nz\"\n"), n, 500)
	if err != nil || len(res.Rows) != 2 || res.Rows[0][1] != nil || *res.Rows[1][1] != "x,\"y\"\nz" {
		t.Fatalf("csv: %+v %v", res, err)
	}
	if got := parseTag(strings.NewReader("BEGIN\nINSERT 0 3\nCOMMIT\n")); got != 3 {
		t.Errorf("tag: %d", got)
	}
	one := "5"
	if affectedRows(api.QueryResult{Rows: [][]*string{{&one}}}) != 5 {
		t.Error("affected")
	}
}
