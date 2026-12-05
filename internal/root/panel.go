package root

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"gripen/internal/api"
)

const WebUnitFile = "/etc/systemd/system/gripen-web.service"

// WebUnit is gripen-web's service. It always listens on WebSock for Caddy;
// listen adds the direct HTTPS port (empty = none). The gripen group owns the
// socket directory; caddy is the only other member.
func WebUnit(listen string) string {
	flag := ""
	if listen != "" {
		flag = " --listen " + listen
	}
	return `# Managed by gripen.
[Unit]
Description=Gripen web panel (unprivileged)
After=network.target gripen-root.service
Wants=gripen-root.service

[Service]
User=gripen
Group=gripen
ExecStart=/usr/local/bin/gripen web` + flag + `
RuntimeDirectory=gripen-web
RuntimeDirectoryMode=0750
Environment=GOMEMLIMIT=48MiB
Restart=on-failure
RestartSec=2
UMask=0077
MemoryMax=128M
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/gripen/web
NoExecPaths=/
ExecPaths=/usr/local/bin/gripen -/lib -/lib64 -/usr/lib -/usr/lib64
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
`
}

// webPort is the direct listener's port from the unit, "" when it has none.
func webPort() string {
	b, _ := os.ReadFile(WebUnitFile)
	if m := reListen.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return ""
}

// ensureWebUnit brings gripen-web's unit up to the current template after an
// upgrade (keeping its port), so new sandboxing takes effect.
func ensureWebUnit() {
	old, err := os.ReadFile(WebUnitFile)
	if err != nil {
		return
	}
	listen := ""
	if p := webPort(); p != "" {
		listen = ":" + p
	}
	if want := WebUnit(listen); string(old) != want && writeAtomic(WebUnitFile, []byte(want), 0o644) == nil {
		run("systemctl", "daemon-reload")
		run("systemctl", "try-restart", "gripen-web")
	}
}

func (s *Server) getPanel(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	p := s.panel
	s.mu.Unlock()
	p.Port = webPort() != ""
	reply(w, p, nil)
}

// putPanel sets the server's address. Caddy is updated first; the panel's
// own listener changes only after the reply, by restarting gripen-web.
func (s *Server) putPanel(w http.ResponseWriter, r *http.Request) {
	var in api.Panel
	if err := decode(r, &in); err != nil {
		reply(w, nil, err)
		return
	}
	in.Host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Host), "."))
	if in.Host != "" && (!api.ValidDomain(in.Host) || strings.HasPrefix(in.Host, "*.")) {
		reply(w, nil, errors.New("enter a DNS name that points at this server, e.g. panel.example.com"))
		return
	}
	if in.Host == "" && !in.Port {
		reply(w, nil, errors.New("without a server address the panel needs its port; it would be unreachable"))
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := applyCaddy(s.list(), in); err != nil {
		reply(w, nil, err)
		return
	}
	s.panel = in
	if err := s.save(); err != nil {
		reply(w, nil, err)
		return
	}
	restart := false
	if cur := webPort() != ""; cur != in.Port {
		listen := ""
		if in.Port {
			listen = ":2610"
		}
		if err := writeAtomic(WebUnitFile, []byte(WebUnit(listen)), 0o644); err != nil {
			reply(w, nil, err)
			return
		}
		run("systemctl", "daemon-reload")
		if s.fw.Enabled { // the panel port's always-open rule follows the unit
			applyFirewall(s.fw)
		}
		restart = true
	}
	reply(w, map[string]bool{"restart": restart}, nil)
	if restart {
		go func() {
			time.Sleep(time.Second)
			run("systemctl", "restart", "gripen-web")
		}()
	}
}
