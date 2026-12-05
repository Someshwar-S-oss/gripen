package root

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"gripen/internal/api"
)

var errNoWAF = errors.New("the WAF isn't installed; install it under Security first")

// --- WAF (Coraza + OWASP CRS inside Caddy) ---

var waf struct {
	sync.Mutex
	known, ok bool
}

// The WAF build of Caddy is downloaded from caddyserver.com, which builds it
// on request, so there is no checksum to pin. Root never executes the caddy
// binary itself: every check and validate runs as the caddy user, which is
// what the binary runs as anyway.
func caddyCmd(bin string, args ...string) *exec.Cmd {
	return exec.Command("runuser", append([]string{"-u", "caddy", "--", bin}, args...)...)
}

func caddyValidate() error {
	return run("runuser", "-u", "caddy", "--", "caddy", "validate", "--config", CaddyMain, "--adapter", "caddyfile")
}

// wafAvailable reports whether the installed Caddy has the Coraza module.
func wafAvailable() bool {
	waf.Lock()
	defer waf.Unlock()
	if !waf.known {
		out, _ := caddyCmd("caddy", "list-modules").Output()
		waf.ok, waf.known = bytes.Contains(out, []byte("http.handlers.waf")), true
	}
	return waf.ok
}

const (
	caddyBin     = "/usr/bin/caddy"
	caddyDefault = "/usr/bin/caddy.default"
	corazaURL    = "https://caddyserver.com/api/download?os=linux&arch=%s&p=github.com/corazawaf/coraza-caddy/v2"
)

// installWAF swaps the distribution's Caddy for an official caddyserver.com
// build that includes coraza-caddy. dpkg-divert keeps apt upgrades from
// overwriting it; the original stays at caddy.default.
func (s *Server) installWAF(w http.ResponseWriter, r *http.Request) {
	defer s.lockSite("security:waf")()
	o := &oplog{Writer: newStream(w)}
	if err := s.doInstallWAF(o); err != nil {
		o.fail("%v", err)
		return
	}
	o.ok("waf")
}

func (s *Server) doInstallWAF(o io.Writer) error {
	if wafAvailable() {
		fmt.Fprintln(o, "Caddy already has the Coraza WAF module.")
		return nil
	}
	url := fmt.Sprintf(corazaURL, runtime.GOARCH)
	fmt.Fprintf(o, "Downloading Caddy with coraza-caddy from caddyserver.com (%s)\n", runtime.GOARCH)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download: %s", resp.Status)
	}
	tmp := caddyBin + ".gripen-new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, 200<<20))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	fmt.Fprintf(o, "Got %.1f MB; checking the binary\n", float64(n)/(1<<20))
	mods, err := caddyCmd(tmp, "list-modules").Output()
	if err != nil || !bytes.Contains(mods, []byte("http.handlers.waf")) {
		os.Remove(tmp)
		return errors.New("the downloaded Caddy doesn't run or lacks the WAF module")
	}
	ver, _ := caddyCmd(tmp, "version").Output()
	fmt.Fprintf(o, "Caddy %s", ver)

	if _, err := os.Stat(caddyDefault); err != nil {
		if err := run("dpkg-divert", "--local", "--divert", caddyDefault, "--rename", caddyBin); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	if err := os.Rename(tmp, caddyBin); err != nil {
		return err
	}
	if err := caddyValidate(); err == nil {
		err = run("systemctl", "restart", "caddy")
	}
	if err != nil {
		fmt.Fprintf(o, "New Caddy failed (%v); restoring the previous one\n", err)
		copyBack(caddyDefault, caddyBin)
		run("systemctl", "restart", "caddy")
		return err
	}
	waf.Lock()
	waf.known = false
	waf.Unlock()
	fmt.Fprintln(o, "Caddy restarted with the WAF module. Turn the WAF on per site in its settings.")
	return nil
}

func copyBack(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return writeAtomic(dst, b, 0o755)
}

// --- fail2ban ---

const f2bFilter = `# Managed by gripen.
[Definition]
failregex = ^.*auth failure: .* from <HOST>$
ignoreregex =
`

// SSH and the panel are banned at the firewall. Sites behind Cloudflare
// aren't: banning by client IP there would ban Cloudflare.
const f2bJail = `# Managed by gripen; changes are overwritten.
[DEFAULT]
banaction = nftables-multiport
banaction_allports = nftables-allports
backend = systemd
bantime = 1h
bantime.increment = true
bantime.maxtime = 1w
findtime = 10m
maxretry = 5
ignoreip = 127.0.0.1/8 ::1

[sshd]
enabled = true
port = ssh

[gripen-panel]
enabled = true
port = %s
filter = gripen-panel
journalmatch = _SYSTEMD_UNIT=gripen-web.service
`

func (s *Server) installFail2ban(w http.ResponseWriter, r *http.Request) {
	defer s.lockSite("security:fail2ban")()
	o := &oplog{Writer: newStream(w)}
	port := r.URL.Query().Get("panel_port")
	if p, err := netip.ParseAddrPort("127.0.0.1:" + port); err != nil || p.Port() == 0 {
		port = "2610"
	}
	if _, err := exec.LookPath("fail2ban-client"); err != nil {
		fmt.Fprintln(o, "$ apt-get install fail2ban nftables")
		cmd := exec.Command("apt-get", "install", "-y", "-q", "--no-install-recommends", "fail2ban", "nftables", "python3-systemd")
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		cmd.Stdout, cmd.Stderr = o, o
		if err := cmd.Run(); err != nil {
			o.fail("apt-get: %v", err)
			return
		}
	}
	for _, f := range []struct{ path, content string }{
		{"/etc/fail2ban/filter.d/gripen-panel.conf", f2bFilter},
		{"/etc/fail2ban/jail.d/gripen.local", fmt.Sprintf(f2bJail, port)},
	} {
		if err := writeAtomic(f.path, []byte(f.content), 0o644); err != nil {
			o.fail("%v", err)
			return
		}
	}
	if err := run("systemctl", "enable", "fail2ban"); err == nil {
		err = run("systemctl", "restart", "fail2ban")
	}
	time.Sleep(time.Second)
	if err := run("fail2ban-client", "ping"); err != nil {
		out, _ := execOutput("journalctl", "-u", "fail2ban", "-n", "20", "--no-pager", "-o", "cat")
		o.fail("fail2ban didn't start: %v\n%s", err, out)
		return
	}
	fmt.Fprintln(o, "fail2ban is watching SSH and the panel: 5 failures in 10 minutes bans an IP for 1 hour (longer for repeat offenders).")
	o.ok("fail2ban")
}

var jails = []string{"sshd", "gripen-panel"}

func (s *Server) unban(w http.ResponseWriter, r *http.Request) {
	var in struct{ IP string }
	if err := decode(r, &in); err != nil {
		reply(w, nil, err)
		return
	}
	ip, err := netip.ParseAddr(in.IP)
	if err != nil {
		reply(w, nil, errors.New("not an IP address"))
		return
	}
	for _, j := range jails {
		run("fail2ban-client", "set", j, "unbanip", ip.String())
	}
	reply(w, map[string]bool{"ok": true}, nil)
}

// --- status ---

func (s *Server) security(w http.ResponseWriter, r *http.Request) {
	var st api.Security
	if b, err := exec.Command(caddyBin, "version").Output(); err == nil {
		st.Caddy = strings.Fields(string(b))[0]
	}
	st.WAF = wafAvailable()
	if _, err := exec.LookPath("fail2ban-client"); err == nil {
		st.Fail2ban = "installed"
		if run("fail2ban-client", "ping") == nil {
			st.Fail2ban = "running"
			for _, j := range jails {
				out, err := execOutput("fail2ban-client", "get", j, "banip")
				if err != nil {
					continue
				}
				jail := api.Jail{Name: j}
				for _, f := range strings.Fields(string(out)) {
					if _, err := netip.ParseAddr(f); err == nil {
						jail.Banned = append(jail.Banned, f)
					}
				}
				st.Jails = append(st.Jails, jail)
			}
		}
	}
	reply(w, st, nil)
}
