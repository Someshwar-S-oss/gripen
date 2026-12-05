package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"gripen/internal/api"
)

// reauth re-checks the admin password for sensitive views; failures count
// toward the login lockout like any other.
func (s *Server) reauth(r *http.Request, pw string) bool {
	ip := clientIP(r)
	if !s.lim.take(ip) {
		return false
	}
	s.store.mu.Lock()
	var hash []byte
	if a := s.store.st.Admin; a != nil {
		hash = []byte(a.Hash)
	}
	s.store.mu.Unlock()
	if hash == nil || !checkPassword(hash, pw) {
		s.lim.note(ip, "bad password on re-authentication")
		return false
	}
	s.lim.reset(ip)
	return true
}

// --- settings: alerts and updates ---

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	s.store.mu.Lock()
	c := s.store.st.Alerts
	s.store.mu.Unlock()
	hasDiscord, hasTG, hasPass := c.Discord != "", c.TelegramToken != "", c.SMTPPass != ""
	c.Discord, c.TelegramToken, c.SMTPPass = "", "", "" // shown as "saved", never echoed
	var upd api.UpdateInfo
	s.root.Do(r.Context(), actor(r), "GET", "/update", nil, &upd)
	// Secrets are never echoed back; the form shows whether they're set.
	s.render(w, r, "settings", "Settings", map[string]any{
		"A": c, "HasDiscord": hasDiscord, "HasTG": hasTG, "HasPass": hasPass, "Update": map[string]any{"Upd": upd}, "Panel": s.panel(r.Context(), actor(r)), "ReqHost": r.Host,
	})
}

func (s *Server) saveAlerts(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	port, _ := strconv.Atoi(f("smtp_port"))
	s.store.mu.Lock()
	c := s.store.st.Alerts
	s.store.mu.Unlock()
	keep := func(cur *string, field string) { // blank secret field = unchanged; "-" clears
		switch v := strings.TrimSpace(f(field)); v {
		case "":
		case "-":
			*cur = ""
		default:
			*cur = v
		}
	}
	keep(&c.Discord, "discord")
	keep(&c.TelegramToken, "telegram_token")
	keep(&c.SMTPPass, "smtp_pass")
	c.TelegramChat = strings.TrimSpace(f("telegram_chat"))
	if c.TelegramToken == "" {
		c.TelegramChat = ""
	}
	c.SMTPHost, c.SMTPPort, c.SMTPUser = strings.TrimSpace(f("smtp_host")), port, strings.TrimSpace(f("smtp_user"))
	c.MailFrom, c.MailTo, c.Successes = strings.TrimSpace(f("mail_from")), strings.TrimSpace(f("mail_to")), f("successes") == "on"
	if c.SMTPHost == "" {
		c.SMTPPort, c.SMTPUser, c.SMTPPass, c.MailFrom, c.MailTo = 0, "", "", "", ""
	}
	if err := c.validate(); err != nil {
		s.back(w, r, "/settings#alerts", "Alerts not saved: "+err.Error())
		return
	}
	s.store.mu.Lock()
	s.store.st.Alerts = c
	err := s.store.save()
	s.store.mu.Unlock()
	msg := "Alert settings saved."
	if err != nil {
		msg = err.Error()
	}
	s.back(w, r, "/settings#alerts", msg)
}

func (s *Server) testAlert(w http.ResponseWriter, r *http.Request) {
	s.store.mu.Lock()
	c := s.store.st.Alerts
	s.store.mu.Unlock()
	if !c.any() {
		s.frag(w, "op-result", map[string]any{"Err": "no channel is configured yet"})
		return
	}
	err := deliver(c, "["+s.alerts.host+"] Test alert from Gripen", "If you can read this, alerts work. Sent "+time.Now().UTC().Format(time.RFC1123)+".")
	s.frag(w, "op-result", map[string]any{"OK": err == nil, "Msg": "Test alert sent to every configured channel.", "Err": errStr(err)})
}

func (s *Server) checkUpdate(w http.ResponseWriter, r *http.Request) {
	var upd api.UpdateInfo
	err := s.root.Do(r.Context(), actor(r), "GET", "/update?check=1", nil, &upd)
	s.frag(w, "update", map[string]any{"Upd": upd, "Err": errStr(err)})
}

func (s *Server) doUpdate(w http.ResponseWriter, r *http.Request) {
	v, logText, err := s.runOp(r.Context(), actor(r), "/update", nil)
	s.frag(w, "op-result", map[string]any{"OK": err == nil, "Msg": "Updated to " + v + ". The panel is restarting; reload in a few seconds.", "Err": errStr(err), "Log": logText})
}

// --- firewall and Cloudflare (on the Security page) ---

func (s *Server) saveFirewall(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	fw := api.Firewall{Enabled: r.PostFormValue("enabled") == "on"}
	ports, protos, froms, notes := r.PostForm["port"], r.PostForm["proto"], r.PostForm["from"], r.PostForm["note"]
	for i := range ports {
		if strings.TrimSpace(ports[i]) == "" || i >= len(protos) || i >= len(froms) || i >= len(notes) {
			continue
		}
		fw.Rules = append(fw.Rules, api.FwRule{Port: ports[i], Proto: protos[i], From: froms[i], Note: notes[i]})
	}
	msg := "Firewall applied. Confirm it below within 2 minutes or it reverts by itself."
	if err := s.root.Do(r.Context(), actor(r), "PUT", "/firewall", fw, nil); err != nil {
		msg = "Firewall not changed: " + err.Error()
	}
	s.back(w, r, "/security#firewall", msg)
}

func (s *Server) confirmFirewall(w http.ResponseWriter, r *http.Request) {
	msg := "Firewall change confirmed and saved."
	if err := s.root.Do(r.Context(), actor(r), "POST", "/firewall/confirm", nil, nil); err != nil {
		msg = "Not confirmed: " + err.Error()
	}
	s.back(w, r, "/security#firewall", msg)
}

func (s *Server) saveCloudflare(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("enabled") == "on"
	msg := "Real visitor IPs from Cloudflare are off."
	if on {
		msg = "Caddy now trusts CF-Connecting-IP from Cloudflare's ranges; apps see the visitor's IP in X-Real-IP and X-Forwarded-For."
	}
	if err := s.root.Do(r.Context(), actor(r), "PUT", "/cloudflare", map[string]bool{"enabled": on}, nil); err != nil {
		msg = "Not changed: " + err.Error()
	}
	s.back(w, r, "/security#cloudflare", msg)
}
