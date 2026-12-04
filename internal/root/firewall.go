package root

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gripen/internal/api"
)

// The firewall is one nftables table, "inet gripen", with a default-drop
// input chain. SSH (every port sshd listens or is connected on), the panel
// port and 80/443 are always open, whatever the rules say, so a change can
// never lock you out. A change also reverts by itself unless it's confirmed
// from the panel within confirmWindow.

const (
	fwFile        = "/etc/gripen/firewall.nft"
	confirmWindow = 2 * time.Minute
	maxRules      = 100
)

type fwPending struct {
	prev, next api.Firewall
	at         time.Time
	timer      *time.Timer
}

type lockedPort struct {
	port  int
	proto string
	why   string
}

var reListen = regexp.MustCompile(`--listen\s+\S*:(\d+)`)

// lockedPorts are opened unconditionally.
func lockedPorts() []lockedPort {
	ports := map[int]bool{}
	if out, err := exec.Command("sshd", "-T").Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			if v, ok := strings.CutPrefix(l, "port "); ok {
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
					ports[n] = true
				}
			}
		}
	}
	// Socket-activated ssh (Ubuntu 22.10+) and live sessions on any port.
	for _, args := range [][]string{{"-Hltnp"}, {"-Htnp", "state", "established"}} {
		out, _ := exec.Command("ss", args...).Output()
		for _, l := range strings.Split(string(out), "\n") {
			if !strings.Contains(l, `"sshd`) {
				continue
			}
			f := strings.Fields(l) // [State] Recv-Q Send-Q Local Peer Process
			if len(f) >= 4 {
				local := f[2]
				if args[0] == "-Hltnp" {
					local = f[3]
				}
				if i := strings.LastIndex(local, ":"); i >= 0 {
					if n, err := strconv.Atoi(local[i+1:]); err == nil {
						ports[n] = true
					}
				}
			}
		}
	}
	if out, err := exec.Command("systemctl", "show", "ssh.socket", "-p", "Listen", "--value").Output(); err == nil {
		for _, f := range strings.Fields(string(out)) {
			if i := strings.LastIndex(f, ":"); i >= 0 {
				if n, err := strconv.Atoi(f[i+1:]); err == nil {
					ports[n] = true
				}
			}
		}
	}
	if len(ports) == 0 {
		ports[22] = true
	}
	var out []lockedPort
	for _, p := range slices.Sorted(mapKeys(ports)) {
		out = append(out, lockedPort{p, "tcp", "SSH"})
	}
	// The panel's own port, if it has one; behind Caddy it rides on 443.
	// An unreadable unit keeps the default open rather than risk a lockout.
	panel := 2610
	if b, err := os.ReadFile(WebUnitFile); err == nil {
		panel = 0
		if m := reListen.FindSubmatch(b); m != nil {
			panel, _ = strconv.Atoi(string(m[1]))
		}
	}
	if panel > 0 {
		out = append(out, lockedPort{panel, "tcp", "panel"})
	}
	return append(out, lockedPort{80, "tcp", "HTTP"}, lockedPort{443, "tcp", "HTTPS"}, lockedPort{443, "udp", "HTTP/3"})
}

func mapKeys(m map[int]bool) func(func(int) bool) {
	return func(yield func(int) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// fwRuleset renders the table. Every value is a validated port, protocol or
// prefix (api.FwRule.Normalize), or an int we computed.
func fwRuleset(fw api.Firewall, locked []lockedPort) string {
	var b strings.Builder
	b.WriteString("# Managed by gripen; changes are overwritten.\ntable inet gripen\ndelete table inet gripen\n")
	b.WriteString("table inet gripen {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n")
	b.WriteString("\t\tct state established,related accept\n\t\tct state invalid drop\n\t\tiifname \"lo\" accept\n")
	b.WriteString("\t\tmeta l4proto { icmp, ipv6-icmp } accept\n")
	b.WriteString("\t\tudp sport 67 udp dport 68 accept comment \"DHCP\"\n\t\tudp dport 546 accept comment \"DHCPv6\"\n")
	for _, l := range locked {
		fmt.Fprintf(&b, "\t\t%s dport %d accept comment \"always open: %s\"\n", l.proto, l.port, l.why)
	}
	for _, r := range fw.Rules {
		src := ""
		if r.From != "" {
			fam := "ip"
			if strings.Contains(r.From, ":") {
				fam = "ip6"
			}
			src = fam + " saddr " + r.From + " "
		}
		fmt.Fprintf(&b, "\t\t%s%s dport %s accept", src, r.Proto, r.Port)
		if r.Note != "" {
			fmt.Fprintf(&b, " comment %q", r.Note)
		}
		b.WriteString("\n")
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// applyFirewall loads fw (or removes the table if disabled).
func applyFirewall(fw api.Firewall) error {
	if !fw.Enabled {
		os.Remove(fwFile)
		exec.Command("nft", "delete", "table", "inet", "gripen").Run()
		return nil
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return errors.New("nftables isn't installed (apt install nftables)")
	}
	if err := writeAtomic(fwFile, []byte(fwRuleset(fw, lockedPorts())), 0o600); err != nil {
		return err
	}
	if err := run("nft", "-c", "-f", fwFile); err != nil {
		return fmt.Errorf("nftables rejected the rules: %w", err)
	}
	return run("nft", "-f", fwFile)
}

func fwActive() bool { return exec.Command("nft", "list", "table", "inet", "gripen").Run() == nil }

func ufwActive() bool {
	out, _ := exec.Command("ufw", "status").Output()
	return bytes.Contains(out, []byte("Status: active"))
}

func (s *Server) getFirewall(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	fw := s.fw
	if p := s.fwPending; p != nil {
		fw = p.next
		at := p.at
		fw.Pending = &at
	}
	s.mu.Unlock()
	for _, l := range lockedPorts() {
		fw.Locked = append(fw.Locked, fmt.Sprintf("%d/%s (%s)", l.port, l.proto, l.why))
	}
	fw.Active, fw.UFW = fwActive(), ufwActive()
	reply(w, fw, nil)
}

// putFirewall applies a new config on probation.
func (s *Server) putFirewall(w http.ResponseWriter, r *http.Request) {
	var in api.Firewall
	if err := decode(r, &in); err != nil {
		reply(w, nil, err)
		return
	}
	if len(in.Rules) > maxRules {
		reply(w, nil, fmt.Errorf("at most %d rules", maxRules))
		return
	}
	for i := range in.Rules {
		if err := in.Rules[i].Normalize(); err != nil {
			reply(w, nil, fmt.Errorf("rule %d: %w", i+1, err))
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fwPending != nil {
		reply(w, nil, errors.New("confirm or wait out the previous change first"))
		return
	}
	next := api.Firewall{Enabled: in.Enabled, Rules: in.Rules, Cloudflare: s.fw.Cloudflare}
	if err := applyFirewall(next); err != nil {
		applyFirewall(s.fw)
		reply(w, nil, err)
		return
	}
	p := &fwPending{prev: s.fw, next: next, at: time.Now().Add(confirmWindow).UTC()}
	p.timer = time.AfterFunc(confirmWindow, func() { s.revertFirewall(p) })
	s.fwPending = p
	log.Printf("firewall: change applied, reverts at %s unless confirmed", p.at.Format(time.RFC3339))
	reply(w, map[string]time.Time{"reverts_at": p.at}, nil)
}

func (s *Server) revertFirewall(p *fwPending) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fwPending != p {
		return
	}
	s.fwPending = nil
	if err := applyFirewall(p.prev); err != nil {
		log.Printf("firewall: revert failed: %v", err)
	}
	log.Printf("firewall: change not confirmed; reverted")
	s.seq++
	s.feed = append(s.feed, api.FeedEvent{Seq: s.seq, Site: "", Event: api.Event{At: time.Now().UTC(), Msg: "Firewall change wasn't confirmed in time and was reverted"}})
}

func (s *Server) confirmFirewall(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.fwPending
	if p == nil {
		reply(w, nil, errors.New("nothing to confirm (the change may have been reverted)"))
		return
	}
	p.timer.Stop()
	s.fwPending = nil
	s.fw = p.next
	reply(w, map[string]bool{"ok": true}, s.save())
}

// --- Cloudflare real client IPs ---

const CaddyGlobal = "/etc/caddy/gripen-global.caddy"

// Fallback if cloudflare.com can't be reached when the option is turned on.
var cfRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
	"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
	"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
	"2a06:98c0::/29", "2c0f:f248::/32",
}

func fetchCFRanges() []string {
	var out []string
	for _, u := range []string{"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			return cfRanges
		}
		sc := bufio.NewScanner(io.LimitReader(resp.Body, 64<<10))
		for sc.Scan() {
			if p, err := netip.ParsePrefix(strings.TrimSpace(sc.Text())); err == nil {
				out = append(out, p.Masked().String())
			}
		}
		resp.Body.Close()
		cancel()
	}
	if len(out) < 10 {
		return cfRanges
	}
	return out
}

func caddyGlobalContent(cloudflare bool, ranges []string) string {
	s := "# Managed by gripen; changes are overwritten. Imported into the global options block.\n"
	if cloudflare {
		s += "servers {\n\ttrusted_proxies static " + strings.Join(ranges, " ") + "\n\tclient_ip_headers CF-Connecting-IP\n}\n"
	}
	return s
}

// writeCaddyGlobal replaces the global options include, validates and
// reloads, restoring the old file if Caddy rejects it.
func writeCaddyGlobal(content string) error {
	old, _ := os.ReadFile(CaddyGlobal)
	if string(old) == content {
		return nil
	}
	if err := writeAtomic(CaddyGlobal, []byte(content), 0o644); err != nil {
		return err
	}
	if err := run("caddy", "validate", "--config", CaddyMain, "--adapter", "caddyfile"); err != nil {
		writeAtomic(CaddyGlobal, old, 0o644)
		return fmt.Errorf("caddy rejected the config: %w", err)
	}
	return run("systemctl", "reload", "caddy")
}

func (s *Server) putCloudflare(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &in); err != nil {
		reply(w, nil, err)
		return
	}
	ranges := cfRanges
	if in.Enabled {
		ranges = fetchCFRanges()
	}
	if err := writeCaddyGlobal(caddyGlobalContent(in.Enabled, ranges)); err != nil {
		reply(w, nil, err)
		return
	}
	s.mu.Lock()
	s.fw.Cloudflare = in.Enabled
	err := s.save()
	s.mu.Unlock()
	reply(w, map[string]int{"ranges": len(ranges)}, err)
}
