package api

import "testing"

func TestNormalize(t *testing.T) {
	ok := Site{Name: "shop", Type: TypeNode, Domains: []string{" Shop.Example.com. ", "shop.example.com"}, Runtime: "node-22", StartCmd: "npm start"}
	if err := ok.Normalize(); err != nil {
		t.Fatal(err)
	}
	if len(ok.Domains) != 1 || ok.Domains[0] != "shop.example.com" || ok.MemoryMB != 256 {
		t.Fatalf("not normalized: %+v", ok)
	}

	bad := map[string]Site{
		"uppercase name":     {Name: "Shop", Type: TypeStatic, Domains: []string{"a.com"}},
		"trailing dash":      {Name: "shop-", Type: TypeStatic, Domains: []string{"a.com"}},
		"path in name":       {Name: "../etc", Type: TypeStatic, Domains: []string{"a.com"}},
		"reserved name":      {Name: "admin", Type: TypeStatic},
		"caddy injection":    {Name: "shop", Type: TypeStatic, Domains: []string{"a.com {\n\troot * /"}},
		"unit injection":     {Name: "shop", Type: TypeNode, Domains: []string{"a.com"}, Runtime: "node-22", StartCmd: "x\nUser=root"},
		"wrong runtime kind": {Name: "shop", Type: TypePython, Domains: []string{"a.com"}, Runtime: "node-22", StartCmd: "x"},
		"public dir escape":  {Name: "shop", Type: TypeStatic, Domains: []string{"a.com"}, PublicDir: "../../etc"},
		"proxy no port":      {Name: "shop", Type: TypeProxy, Domains: []string{"a.com"}, Upstream: "127.0.0.1"},
		"proxy injection":    {Name: "shop", Type: TypeProxy, Domains: []string{"a.com"}, Upstream: "a.com:80\n}"},
		"proxy to metadata":  {Name: "shop", Type: TypeProxy, Domains: []string{"a.com"}, Upstream: "169.254.169.254:80"},
		"proxy to v6 ll":     {Name: "shop", Type: TypeProxy, Domains: []string{"a.com"}, Upstream: "[fe80::1]:80"},
		"repo on metadata":   {Name: "shop", Type: TypeStatic, Domains: []string{"a.com"}, Repo: "https://169.254.169.254:80/x"},
		"repo gcp metadata":  {Name: "shop", Type: TypeStatic, Domains: []string{"a.com"}, Repo: "git@metadata.google.internal:x"},
	}
	for name, s := range bad {
		if err := s.Normalize(); err == nil {
			t.Errorf("%s: accepted %+v", name, s)
		}
	}
}

func TestParseEnv(t *testing.T) {
	env, err := ParseEnv("# comment\nA=1\r\nB = \"two words\"\n\nC='x=y'\n")
	if err != nil || env["A"] != "1" || env["B"] != "two words" || env["C"] != "x=y" {
		t.Fatalf("%v %v", env, err)
	}
	for _, in := range []string{"1BAD=x", "NOEQUALS", "A B=c"} {
		if _, err := ParseEnv(in); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}
