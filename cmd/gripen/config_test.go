package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// TestLink links a folder against a panel with a pinned self-signed
// certificate, then runs a command that takes everything from the link.
func TestLink(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("AppData", t.TempDir())
	t.Setenv("GRIPEN_URL", "https://wrong.example/admin")
	calls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/api/sites/shop" || r.Header.Get("Authorization") != "Bearer gpn_good" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		calls++
		w.Write([]byte(`{"name":"shop","status":"running"}`))
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	pin := hex.EncodeToString(sum[:])
	t.Chdir(t.TempDir())

	t.Setenv("GRIPEN_TOKEN", "gpn_bad")
	if err := link([]string{"--url", srv.URL + "/admin/", "--site", "shop", "--pin", pin}); err == nil {
		t.Fatal("link accepted a refused token")
	}
	if _, err := os.Stat(projectFile); err == nil {
		t.Fatal("refused link wrote " + projectFile)
	}

	t.Setenv("GRIPEN_TOKEN", "gpn_good")
	if err := link([]string{"--url", srv.URL + "/admin/", "--site", "shop", "--pin", pin}); err != nil {
		t.Fatal(err)
	}
	if got := storedToken(srv.URL+"/admin", "shop"); got != "gpn_good" {
		t.Fatalf("stored token %q", got)
	}
	// The stored token and .gripen.json win over the environment.
	t.Setenv("GRIPEN_TOKEN", "gpn_bad")
	if err := client("releases", nil); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("panel saw %d good calls, want 2", calls)
	}
}

func TestProjectConfig(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("AppData", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	root := t.TempDir()
	sub := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, projectFile), []byte(`{"url":"https://p.example/admin","site":"shop","dir":"dist"}`), 0o644)
	t.Chdir(sub)

	p, dir, err := findProject()
	if err != nil || p.Site != "shop" || p.URL != "https://p.example/admin" || p.Dir != "dist" {
		t.Fatalf("findProject = %+v, %v", p, err)
	}
	if d1, _ := filepath.EvalSymlinks(dir); d1 != mustEval(t, root) {
		t.Fatalf("project dir %s, want %s", dir, root)
	}

	if storedToken(p.URL, "shop") != "" {
		t.Fatal("token before saving")
	}
	f, err := saveToken(p.URL+"/", "shop", "gpn_a")
	if err != nil {
		t.Fatal(err)
	}
	saveToken(p.URL, "blog", "gpn_b")
	if got := storedToken(p.URL, "shop"); got != "gpn_a" {
		t.Fatalf("shop token = %q", got)
	}
	if got := storedToken(p.URL, "blog"); got != "gpn_b" {
		t.Fatalf("blog token = %q", got)
	}
	if fi, err := os.Stat(f); err != nil || (fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/') {
		t.Fatalf("tokens file mode: %v %v", fi.Mode(), err)
	}

	t.Chdir(t.TempDir())
	if p, _, err := findProject(); err != nil || p.Site != "" {
		t.Fatalf("outside a project: %+v %v", p, err)
	}
}

func mustEval(t *testing.T, p string) string {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
