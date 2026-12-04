package root

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gripen/internal/api"
)

type ent struct {
	name, body, link string
	dir              bool
}

func tgz(t *testing.T, es []ent) *os.File {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg}
		if e.dir {
			h.Typeflag, h.Mode, h.Size = tar.TypeDir, 0o755, 0
		}
		if e.link != "" {
			h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, e.link, 0
		}
		tw.WriteHeader(h)
		tw.Write([]byte(e.body))
	}
	tw.Close()
	gz.Close()
	return tmpFile(t, buf.Bytes())
}

func tmpFile(t *testing.T, b []byte) *os.File {
	f, err := os.CreateTemp(t.TempDir(), "a")
	if err != nil {
		t.Fatal(err)
	}
	f.Write(b)
	t.Cleanup(func() { f.Close() })
	return f
}

func TestExtract(t *testing.T) {
	// A single top-level dir is unwrapped; relative symlinks inside stay.
	dest := filepath.Join(t.TempDir(), "rel")
	err := Extract(tgz(t, []ent{
		{name: "dist/", dir: true},
		{name: "dist/index.html", body: "hi"},
		{name: "dist/node_modules/.bin/x", link: "../pkg/x.js"},
		{name: "dist/node_modules/pkg/x.js", body: "js"},
	}), dest)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "index.html")); string(b) != "hi" {
		t.Fatal("top dir not stripped")
	}

	escapes := map[string][]ent{
		"dotdot":         {{name: "../evil", body: "x"}},
		"absolute":       {{name: "/etc/evil", body: "x"}},
		"abs symlink":    {{name: "a", link: "/etc/passwd"}},
		"escape symlink": {{name: "a/b", link: "../../x"}},
		"write via link": {{name: "l", link: "."}, {name: "x/../../../evil", body: "x"}},
	}
	for name, es := range escapes {
		d := filepath.Join(t.TempDir(), "rel")
		if err := Extract(tgz(t, es), d); err == nil {
			t.Errorf("%s: extracted without error", name)
		}
		if _, err := os.Stat(d); err == nil {
			t.Errorf("%s: partial release left behind", name)
		}
	}

	// zip with a macOS junk folder
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	for _, n := range []string{"site/index.html", "__MACOSX/site/._index.html"} {
		w, _ := zw.Create(n)
		w.Write([]byte("z"))
	}
	zw.Close()
	dz := filepath.Join(t.TempDir(), "rel")
	if err := Extract(tmpFile(t, zb.Bytes()), dz); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dz, "index.html")); err != nil {
		t.Fatal("zip top dir not stripped")
	}
	if err := Extract(tmpFile(t, []byte("not an archive")), filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("accepted garbage")
	}
}

func TestEnvFileQuoting(t *testing.T) {
	got := string(envFileContent(map[string]string{"B": `a"b\c$d` + "`e", "A": "x"}))
	want := "A=\"x\"\nB=\"a\\\"b\\\\c\\$d\\`e\"\n"
	if !strings.HasSuffix(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestRendering(t *testing.T) {
	node := &api.Site{Name: "api", Type: api.TypeNode, Domains: []string{"api.example.com"}, Port: 3001, AltPort: 3002,
		Runtime: "node-22", StartCmd: "npm start", MemoryMB: 256, WAF: "block"}
	sites := []*api.Site{
		{Name: "web", Type: api.TypeStatic, Domains: []string{"example.com", "www.example.com"}, SPA: true, PublicDir: "dist"},
		node,
	}
	c := caddyConfig(sites, false, api.Panel{})
	for _, want := range []string{
		"api.example.com {\n\tencode zstd gzip\n\troute {\n\t\treverse_proxy 127.0.0.1:3001 {\n\t\t\theader_up X-Real-IP {client_ip}\n\t\t}\n\t}\n}",
		"example.com, www.example.com {",
		"root * /srv/sites/web/current/dist",
		"try_files {path} /index.html",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("caddy config missing %q:\n%s", want, c)
		}
	}
	if strings.Contains(c, "coraza_waf") {
		t.Error("WAF rendered although Caddy lacks the module")
	}
	node.Slot = "b"
	c = caddyConfig(sites, true, api.Panel{})
	for _, want := range []string{"coraza_waf {", "SecRuleEngine On", "reverse_proxy 127.0.0.1:3002 {"} {
		if !strings.Contains(c, want) {
			t.Errorf("caddy config missing %q:\n%s", want, c)
		}
	}
	if strings.Count(c, "coraza_waf") != 1 {
		t.Error("WAF must only apply to sites that enable it")
	}
	for slot, port := range map[string]string{"a": "3001", "b": "3002"} {
		u := unitFile(node, slot)
		for _, want := range []string{"User=gs-api", "ExecStart=/etc/gripen/run/api.sh", "Environment=PORT=" + port,
			"WorkingDirectory=/srv/sites/api/slot-" + slot, "MemoryMax=256M", "Environment=PATH=/opt/gripen/runtimes/node-22/bin:"} {
			if !strings.Contains(u, want) {
				t.Errorf("unit %s missing %q", slot, want)
			}
		}
	}
}

func TestGoLiveParse(t *testing.T) {
	g, err := parseGoLive(url.Values{"stage": {"1"}})
	if err != nil || g.mode != "stage" {
		t.Fatal(g, err)
	}
	at := time.Now().Add(time.Hour).Format(time.RFC3339)
	if g, err = parseGoLive(url.Values{"at": {at}}); err != nil || g.mode != "schedule" {
		t.Fatal(g, err)
	}
	for _, bad := range []string{"tomorrow", time.Now().Add(-time.Hour).Format(time.RFC3339), time.Now().AddDate(1, 0, 0).Format(time.RFC3339)} {
		if _, err := parseGoLive(url.Values{"at": {bad}}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestFwRuleset(t *testing.T) {
	rs := fwRuleset(api.Firewall{Enabled: true, Rules: []api.FwRule{{Port: "5432", Proto: "tcp", From: "10.0.0.0/8", Note: "db"}, {Port: "6000-6010", Proto: "udp"}}},
		[]lockedPort{{22, "tcp", "SSH"}, {2610, "tcp", "panel"}})
	for _, want := range []string{"policy drop", "ct state established,related accept", "tcp dport 22 accept", "tcp dport 2610 accept",
		"ip saddr 10.0.0.0/8 tcp dport 5432 accept", "udp dport 6000-6010 accept", "delete table inet gripen"} {
		if !strings.Contains(rs, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, rs)
		}
	}
}

func TestParseSQLiteJSON(t *testing.T) {
	res, err := parseSQLiteJSON([]byte(`[{"z":1,"a":null,"m":"x"},{"z":2,"a":"b","m":"y"}]` + "\n"))
	if err != nil || strings.Join(res.Columns, ",") != "z,a,m" || len(res.Rows) != 2 || res.Rows[0][1] != nil || *res.Rows[1][2] != "y" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestCaddyMachineHost(t *testing.T) {
	host := "box.example.com"
	sites := []*api.Site{
		{Name: "home", Type: api.TypeStatic, Domains: []string{host}},
		{Name: "api", Type: api.TypeNode, Port: 3001, Domains: []string{"api.example.com"}},
		{Name: "backend2", Type: api.TypeProxy, Upstream: "127.0.0.1:9000"},
	}
	c := caddyConfig(sites, false, api.Panel{Host: host})
	for _, want := range []string{
		"api.example.com {", host + " {", "handle /admin/* {", "reverse_proxy unix//run/gripen-web/web.sock",
		"redir /backend2 /backend2/", "handle_path /backend2/* {", "header_up X-Forwarded-Prefix /backend2",
		"handle_path /api/* {", "handle_path /home/* {",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("config lacks %q:\n%s", want, c)
		}
	}
	if strings.Count(c, host+" {") != 1 || strings.Contains(c, "Nothing here yet") {
		t.Errorf("the host's own site should serve / inside the single host block:\n%s", c)
	}
	if strings.Contains(caddyConfig([]*api.Site{{Name: "b", Type: api.TypeProxy, Upstream: "127.0.0.1:9000"}}, false, api.Panel{}), "{") {
		t.Error("a site without domains needs no block when there is no panel host")
	}
}
