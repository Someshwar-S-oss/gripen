package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"gripen/internal/api"
)

// Alerts are sent by gripen-web, the unprivileged process: root never talks
// to Discord, Telegram or a mail server. Secrets live in web's 0600 state.

type AlertConfig struct {
	Discord       string `json:"discord,omitempty"`
	TelegramToken string `json:"telegram_token,omitempty"`
	TelegramChat  string `json:"telegram_chat,omitempty"`
	SMTPHost      string `json:"smtp_host,omitempty"`
	SMTPPort      int    `json:"smtp_port,omitempty"`
	SMTPUser      string `json:"smtp_user,omitempty"`
	SMTPPass      string `json:"smtp_pass,omitempty"`
	MailFrom      string `json:"mail_from,omitempty"`
	MailTo        string `json:"mail_to,omitempty"`
	Successes     bool   `json:"successes,omitempty"` // also announce successful deploys
}

var (
	reDiscord  = regexp.MustCompile(`^https://(canary\.|ptb\.)?discord(app)?\.com/api/webhooks/[0-9]{5,30}/[A-Za-z0-9_-]{20,100}$`)
	reTGToken  = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{30,60}$`)
	reTGChat   = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z0-9_]{5,32})$`)
	reHostname = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
)

func (c *AlertConfig) validate() error {
	if c.Discord != "" && !reDiscord.MatchString(c.Discord) {
		return errors.New("Discord: paste the full webhook URL (https://discord.com/api/webhooks/…)")
	}
	if (c.TelegramToken == "") != (c.TelegramChat == "") {
		return errors.New("Telegram needs both a bot token and a chat ID")
	}
	if c.TelegramToken != "" && (!reTGToken.MatchString(c.TelegramToken) || !reTGChat.MatchString(c.TelegramChat)) {
		return errors.New("Telegram: bot token looks like 123456:ABC…, chat ID like 123456789, -100… or @channel")
	}
	if c.SMTPHost != "" {
		if !reHostname.MatchString(c.SMTPHost) || api.InternalHost(c.SMTPHost) {
			return errors.New("SMTP host is not a valid hostname")
		}
		if c.SMTPPort != 465 && c.SMTPPort != 587 && c.SMTPPort != 25 && c.SMTPPort != 2525 {
			return errors.New("SMTP port: 465 (TLS) or 587/25/2525 (STARTTLS)")
		}
		for _, a := range []string{c.MailFrom, c.MailTo} {
			if _, err := mail.ParseAddress(a); err != nil || strings.ContainsAny(a, "\r\n") {
				return fmt.Errorf("email address %q is not valid", a)
			}
		}
	}
	return nil
}

func (c *AlertConfig) any() bool { return c.Discord != "" || c.TelegramToken != "" || c.SMTPHost != "" }

var alertHTTP = &http.Client{Timeout: 15 * time.Second}

func postJSON(url string, v any) error {
	b, _ := json.Marshal(v)
	resp, err := alertHTTP.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}

func sendMail(c AlertConfig, subject, body string) error {
	addr := net.JoinHostPort(c.SMTPHost, strconv.Itoa(c.SMTPPort))
	tc := &tls.Config{ServerName: c.SMTPHost, MinVersion: tls.VersionTLS12}
	d := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	if c.SMTPPort == 465 {
		conn, err = tls.DialWithDialer(d, "tcp", addr, tc)
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	cl, err := smtp.NewClient(conn, c.SMTPHost)
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	if c.SMTPPort != 465 {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("mail server doesn't offer STARTTLS; refusing to send in clear text")
		}
		if err := cl.StartTLS(tc); err != nil {
			return err
		}
	}
	if c.SMTPUser != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.SMTPUser, c.SMTPPass, c.SMTPHost)); err != nil {
			return err
		}
	}
	from, _ := mail.ParseAddress(c.MailFrom)
	to, _ := mail.ParseAddress(c.MailTo)
	if err := cl.Mail(from.Address); err != nil {
		return err
	}
	if err := cl.Rcpt(to.Address); err != nil {
		return err
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	subject = strings.NewReplacer("\r", " ", "\n", " ").Replace(subject)
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		from.String(), to.String(), subject, time.Now().Format(time.RFC1123Z), strings.ReplaceAll(body, "\n", "\r\n"))
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

// deliver sends to every configured channel and joins the errors.
func deliver(c AlertConfig, subject, body string) error {
	var errs []error
	text := subject
	if body != "" {
		text += "\n" + body
	}
	if c.Discord != "" {
		if err := postJSON(c.Discord, map[string]any{"content": trunc(text, 1900), "allowed_mentions": map[string]any{"parse": []string{}}}); err != nil {
			errs = append(errs, fmt.Errorf("Discord: %w", err))
		}
	}
	if c.TelegramToken != "" {
		if err := postJSON("https://api.telegram.org/bot"+c.TelegramToken+"/sendMessage", map[string]any{"chat_id": c.TelegramChat, "text": trunc(text, 4000), "disable_web_page_preview": true}); err != nil {
			errs = append(errs, fmt.Errorf("Telegram: %w", errors.New(strings.ReplaceAll(err.Error(), c.TelegramToken, "…"))))
		}
	}
	if c.SMTPHost != "" {
		if err := sendMail(c, subject, body); err != nil {
			errs = append(errs, fmt.Errorf("email: %w", err))
		}
	}
	return errors.Join(errs...)
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// --- alert queue ---

type alerter struct {
	mu    sync.Mutex
	q     chan [2]string
	last  map[string]time.Time // throttle key -> last sent
	sent  []time.Time          // global rate limit
	host  string
	store *store
}

func newAlerter(st *store) *alerter {
	h, _ := os.Hostname()
	a := &alerter{q: make(chan [2]string, 64), last: map[string]time.Time{}, host: h, store: st}
	go a.run()
	return a
}

// alert queues a notification. key throttles repeats: the same key isn't
// sent again within every.
func (a *alerter) alert(key string, every time.Duration, subject, body string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if t, ok := a.last[key]; ok && key != "" && now.Sub(t) < every {
		return
	}
	// ponytail: flat 30/hour cap so a crash loop can't spam; per-channel limits if needed.
	recent := a.sent[:0]
	for _, t := range a.sent {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	a.sent = recent
	if len(a.sent) >= 30 {
		return
	}
	a.last[key], a.sent = now, append(a.sent, now)
	select {
	case a.q <- [2]string{"[" + a.host + "] " + subject, body}:
	default:
	}
}

func (a *alerter) run() {
	for m := range a.q {
		a.store.mu.Lock()
		c := a.store.st.Alerts
		a.store.mu.Unlock()
		if !c.any() {
			continue
		}
		if err := deliver(c, m[0], m[1]); err != nil {
			log.Printf("alert not delivered: %v", err)
		}
	}
}

// --- what gets watched ---

type siteUse struct {
	Mem, MemMax uint64
	CPU         float64 // % of one core
	usec        uint64
	at          time.Time
	Hist        []float32 // CPU %, last hour at 10 s
	MemHist     []float32 // MB
}

// monitor polls root for events and app health, and the local machine for
// disk and certificates. One goroutine, mostly asleep.
func (s *Server) monitor() {
	ctx := context.Background()
	var last int64 = -1
	restarts := map[string]int{}
	crashes := map[string][]time.Time{}
	status := map[string]string{}
	var lastCerts, lastUpd time.Time
	tick := time.NewTicker(10 * time.Second)
	for n := 0; ; n++ {
		s.sampleUsage(ctx)
		if n%2 == 0 {
			var f api.Feed
			if err := s.root.Do(ctx, "monitor", "GET", fmt.Sprintf("/events?after=%d", max(last, 0)), nil, &f); err == nil {
				switch {
				case last < 0: // just started: no backlog alerts
				case f.Latest < last: // root restarted, so its whole feed is new
					if s.root.Do(ctx, "monitor", "GET", "/events?after=0", nil, &f) == nil {
						s.feedAlerts(f.Events)
					}
				default:
					s.feedAlerts(f.Events)
				}
				last = f.Latest
			}
		}
		if n%6 == 0 {
			var sites []api.Site
			if s.root.Do(ctx, "monitor", "GET", "/sites", nil, &sites) == nil {
				for _, st := range sites {
					if prev, ok := restarts[st.Name]; ok && st.Restarts > prev {
						for range st.Restarts - prev {
							crashes[st.Name] = append(crashes[st.Name], time.Now())
						}
					}
					restarts[st.Name] = st.Restarts
					var keep []time.Time
					for _, t := range crashes[st.Name] {
						if time.Since(t) < 10*time.Minute {
							keep = append(keep, t)
						}
					}
					crashes[st.Name] = keep
					if len(keep) >= 3 {
						s.alerts.alert("crash:"+st.Name, time.Hour, "⚠ "+st.Name+" keeps crashing",
							fmt.Sprintf("%d automatic restarts in the last 10 minutes. Check its logs in the panel.", len(keep)))
					}
					if st.Status == "failed" && status[st.Name] != "failed" {
						s.alerts.alert("failed:"+st.Name, time.Hour, "⚠ "+st.Name+" is down", "systemd reports the app as failed.")
					}
					status[st.Name] = st.Status
				}
			}
			snap := s.stats.snapshot()
			if p := pctOf(snap.DiskUsed, snap.DiskTotal); p >= 90 {
				s.alerts.alert("disk", 6*time.Hour, fmt.Sprintf("⚠ Disk %d%% full", p),
					fmt.Sprintf("%.1f of %.1f GB used on /.", float64(snap.DiskUsed)/(1<<30), float64(snap.DiskTotal)/(1<<30)))
			}
			if p := pctOf(snap.MemUsed, snap.MemTotal); p >= 95 {
				s.alerts.alert("mem", 3*time.Hour, fmt.Sprintf("⚠ Memory %d%% used", p), "Consider lowering site memory limits or adding swap.")
			}
			if time.Since(lastCerts) > 6*time.Hour && n > 0 {
				lastCerts = time.Now()
				s.checkCerts(sites)
			}
			if time.Since(lastUpd) > 24*time.Hour {
				lastUpd = time.Now()
				var u api.UpdateInfo
				if s.root.Do(ctx, "monitor", "GET", "/update", nil, &u) == nil && u.Available {
					s.alerts.alert("update:"+u.Latest, 30*24*time.Hour, "Gripen "+u.Latest+" is available", "You're on "+u.Current+". Update from Settings in the panel.")
				}
			}
		}
		<-tick.C
	}
}

func pctOf(a, b uint64) int { return int(float64(a) / float64(max(b, 1)) * 100) }

func (s *Server) feedAlerts(evs []api.FeedEvent) {
	s.store.mu.Lock()
	successes := s.store.st.Alerts.Successes
	s.store.mu.Unlock()
	for _, e := range evs {
		who := e.Site
		if who == "" {
			who = "server"
		}
		switch {
		case !e.OK:
			s.alerts.alert("", 0, "❌ "+who+": "+trunc(e.Msg, 120), e.Msg)
		case strings.Contains(e.Msg, "schedul") || successes:
			s.alerts.alert("", 0, "✅ "+who+": "+trunc(e.Msg, 120), "")
		}
	}
}

// checkCerts reads each domain's certificate from the local Caddy and warns
// when it's within 14 days of expiry: Caddy renews at 30 days, so that
// means renewal has been failing for two weeks.
func (s *Server) checkCerts(sites []api.Site) {
	for _, st := range sites {
		for _, d := range st.Domains {
			if strings.HasPrefix(d, "*.") || strings.HasSuffix(d, ".localhost") || d == "localhost" {
				continue
			}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", "127.0.0.1:443",
				&tls.Config{ServerName: d, InsecureSkipVerify: true}) // only reading the expiry date
			if err != nil {
				continue
			}
			certs := conn.ConnectionState().PeerCertificates
			conn.Close()
			if len(certs) == 0 || strings.Contains(certs[0].Issuer.CommonName, "Caddy Local Authority") {
				continue
			}
			if left := time.Until(certs[0].NotAfter); left < 14*24*time.Hour {
				s.alerts.alert("cert:"+d, 24*time.Hour, fmt.Sprintf("⚠ Certificate for %s expires in %d days", d, int(left.Hours()/24)),
					"Caddy hasn't managed to renew it. Check that DNS still points here and ports 80/443 are open.")
			}
		}
	}
}

// sampleUsage records per-site memory and CPU from root's cgroup readings.
func (s *Server) sampleUsage(ctx context.Context) {
	var u map[string]api.Usage
	if s.root.Do(ctx, "monitor", "GET", "/usage", nil, &u) != nil {
		return
	}
	now := time.Now()
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	for name, v := range u {
		su := s.usage[name]
		if su == nil {
			su = &siteUse{}
			s.usage[name] = su
		}
		if !su.at.IsZero() && v.CPUUsec >= su.usec {
			su.CPU = float64(v.CPUUsec-su.usec) / float64(now.Sub(su.at).Microseconds()) * 100
		}
		su.usec, su.at, su.Mem, su.MemMax = v.CPUUsec, now, v.Mem, v.MemMax
		su.Hist = appendCap(su.Hist, float32(su.CPU), 360)
		su.MemHist = appendCap(su.MemHist, float32(v.Mem>>20), 360)
	}
	for name := range s.usage {
		if _, ok := u[name]; !ok {
			delete(s.usage, name)
		}
	}
}

func appendCap(h []float32, v float32, n int) []float32 {
	h = append(h, v)
	if len(h) > n {
		h = h[len(h)-n:]
	}
	return h
}

func (s *Server) siteUsage() map[string]siteUse {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	out := make(map[string]siteUse, len(s.usage))
	for k, v := range s.usage {
		c := *v
		c.Hist = append([]float32(nil), v.Hist...)
		c.MemHist = append([]float32(nil), v.MemHist...)
		out[k] = c
	}
	return out
}
