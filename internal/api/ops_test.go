package api

import "testing"

func TestFwRule(t *testing.T) {
	r := FwRule{Port: " +8080 ", Proto: "TCP", From: "10.1.2.3/8", Note: "vpn"}
	if err := r.Normalize(); err != nil || r.Port != "8080" || r.Proto != "tcp" || r.From != "10.0.0.0/8" {
		t.Fatal(r, err)
	}
	for _, bad := range []FwRule{{Port: "0"}, {Port: "70000"}, {Port: "90-80"}, {Port: "22", Proto: "icmp"},
		{Port: "22", From: "1.2.3.4; accept"}, {Port: "22", Note: `x" accept`}, {Port: "22 ; flush ruleset"}} {
		if bad.Normalize() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestNewerVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"v1.2.10", "v1.2.9", true}, {"v1.2.9", "v1.2.10", false}, {"v2.0.0", "v1.9.9", true}, {"v1.0.0", "v1.0.0", false}, {"v9", "v1.0.0", false}, {"dev", "v1.0.0", false}} {
		if NewerVersion(c.a, c.b) != c.want {
			t.Errorf("NewerVersion(%s, %s) != %v", c.a, c.b, c.want)
		}
	}
}
