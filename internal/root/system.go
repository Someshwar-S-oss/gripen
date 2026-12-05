package root

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gripen/internal/api"
)

// Filesystem layout. Fixed on purpose: every path written into a unit file
// or Caddyfile is built from these plus a validated site name.
const (
	SitesDir   = "/srv/sites"
	EnvDir     = "/etc/gripen/env" // 0700 root: per-site secrets, read by systemd
	RunDir     = "/etc/gripen/run" // 0755 root: per-site start scripts
	StateDir   = "/var/lib/gripen/root"
	RuntimeDir = "/opt/gripen/runtimes"
	UnitDir    = "/etc/systemd/system"
	CaddyMain  = "/etc/caddy/Caddyfile"
	CaddySites = "/etc/caddy/gripen-sites.caddy"
)

// CaddyMainContent is the top-level Caddyfile. Caddy's admin API moves from
// localhost:2019 (reachable by every local user, including site apps) to a
// unix socket only caddy and root can use.
const CaddyMainContent = `# Managed by gripen. Sites live in gripen-sites.caddy.
{
	admin unix//run/caddy/admin.sock
	skip_install_trust
	import ` + CaddyGlobal + `
}

import ` + CaddySites + `
`

// ensureCaddyMain keeps the gripen-managed Caddyfile current after upgrades.
func ensureCaddyMain() {
	if _, err := os.Stat(CaddyGlobal); err != nil {
		writeAtomic(CaddyGlobal, []byte(caddyGlobalContent(false, nil)), 0o644)
	}
	if b, err := os.ReadFile(CaddyMain); err == nil && strings.HasPrefix(string(b), "# Managed by gripen") && string(b) != CaddyMainContent {
		writeAtomic(CaddyMain, []byte(CaddyMainContent), 0o644)
		if err := caddyValidate(); err != nil {
			writeAtomic(CaddyMain, b, 0o644)
			return
		}
		run("systemctl", "reload", "caddy")
	}
}

// run executes a command and folds its output into the error.
func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 2000 {
			msg = msg[len(msg)-2000:]
		}
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, msg)
	}
	return nil
}

func writeAtomic(name string, data []byte, perm os.FileMode) error {
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

func siteDir(name string) string { return filepath.Join(SitesDir, name) }

// Each node/python site has two units, one per slot, so a new release can
// start next to the old one. The live slot is s.Slot.
func unitFor(s *api.Site, slot string) string { return s.User() + "-" + slot + ".service" }

func liveSlot(s *api.Site) string {
	if s.Slot == "" {
		return "a"
	}
	return s.Slot
}

func liveUnit(s *api.Site) string { return unitFor(s, liveSlot(s)) }

func other(slot string) string {
	if slot == "a" {
		return "b"
	}
	return "a"
}

func slotPort(s *api.Site, slot string) int {
	if slot == "b" {
		return s.AltPort
	}
	return s.Port
}

type sysUser struct{ uid, gid int }

func lookupUser(name string) (sysUser, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return sysUser{}, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if uid == 0 || gid == 0 {
		return sysUser{}, errors.New("refusing to act as root")
	}
	return sysUser{uid, gid}, nil
}

// createAccount makes the site's system user and directories:
//
//	/srv/sites/NAME             root:gs-NAME 0750 (0751 static: caddy must traverse)
//	  current -> releases/ID    live release; root-owned, the site user can't repoint it
//	  slot-a, slot-b -> ...     what each slot unit runs
//	  releases/ shared/ home/   owned by the site user
func createAccount(s *api.Site) error {
	if _, err := user.Lookup(s.User()); err == nil {
		return fmt.Errorf("system user %s already exists; remove it or choose another site name", s.User())
	}
	base := siteDir(s.Name)
	if err := run("useradd", "--system", "--user-group", "--no-create-home",
		"--home-dir", filepath.Join(base, "home"), "--shell", "/usr/sbin/nologin",
		"--comment", "gripen site "+s.Name, s.User()); err != nil {
		return err
	}
	u, err := lookupUser(s.User())
	if err != nil {
		return err
	}
	// Static: caddy may traverse to files it is asked for, but not list.
	mode, rel := os.FileMode(0o750), os.FileMode(0o750)
	if s.Type == api.TypeStatic {
		mode, rel = 0o751, 0o751
	}
	if err := os.Mkdir(base, mode); err != nil {
		return err
	}
	if err := os.Chown(base, 0, u.gid); err != nil {
		return err
	}
	if err := os.Chmod(base, mode); err != nil {
		return err
	}
	for _, d := range []string{"releases", "shared", "home"} {
		p, sub := filepath.Join(base, d), os.FileMode(0o750)
		if d == "releases" {
			sub = rel
		}
		if err := os.Mkdir(p, sub); err != nil {
			return err
		}
		if err := os.Chown(p, u.uid, u.gid); err != nil {
			return err
		}
		if err := os.Chmod(p, sub); err != nil {
			return err
		}
	}
	return nil
}

func removeAccount(s *api.Site) error {
	var errs []error
	if _, err := user.Lookup(s.User()); err == nil {
		run("pkill", "-KILL", "-u", s.User())
		if err := run("userdel", s.User()); err != nil {
			errs = append(errs, err)
		}
	}
	// os.RemoveAll does not follow symlinks, so a hostile tree can't redirect it.
	if err := os.RemoveAll(siteDir(s.Name)); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// sitePath is PATH for code running in appDir (a slot link or a release).
func sitePath(s *api.Site, appDir string) string {
	p := "/usr/local/bin:/usr/bin:/bin"
	switch s.Type {
	case api.TypeNode:
		p = filepath.Join(RuntimeDir, s.Runtime, "bin") + ":" + p
	case api.TypePython:
		p = filepath.Join(appDir, ".venv", "bin") + ":" + p
	}
	return p
}

// unitFile renders the sandboxed unit for one slot. Every interpolated value
// is a validated name, an int, or a path we built.
func unitFile(s *api.Site, slot string) string {
	base := siteDir(s.Name)
	dir := filepath.Join(base, "slot-"+slot)
	extra := "Environment=PYTHONUNBUFFERED=1\n"
	if s.Type == api.TypeNode {
		extra = "Environment=NODE_ENV=production\n"
	}
	return fmt.Sprintf(`# Managed by gripen; changes are overwritten.
[Unit]
Description=Gripen site %[1]s (slot %[10]s)
After=network.target

[Service]
User=%[2]s
Group=%[2]s
WorkingDirectory=%[11]s
ExecStart=%[4]s
Environment=PATH=%[5]s
Environment=HOME=%[3]s/home
Environment=PORT=%[6]d
Environment=HOST=127.0.0.1
%[7]sEnvironmentFile=-%[8]s
Restart=on-failure
RestartSec=3
TimeoutStopSec=20
MemoryMax=%[9]dM
TasksMax=512
UMask=0027
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
TemporaryFileSystem=/srv/sites:ro
BindPaths=%[3]s
ReadWritePaths=%[3]s/releases %[3]s/shared %[3]s/home
InaccessiblePaths=-/etc/gripen/env -/var/lib/gripen
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
`, s.Name, s.User(), base, startScript(s), sitePath(s, dir), slotPort(s, slot), extra, envFile(s), s.MemoryMB, slot, dir)
}

func startScript(s *api.Site) string { return filepath.Join(RunDir, s.Name+".sh") }
func envFile(s *api.Site) string     { return filepath.Join(EnvDir, s.Name+".env") }

// writeUnits installs the start script and both slot units. It reports
// whether anything changed. The start command runs as the site user, so its
// content only needs to stay on one line.
func writeUnits(s *api.Site) (bool, error) {
	if !api.SafeCmd(s.StartCmd) {
		return false, errors.New("unsafe start command")
	}
	files := map[string]string{
		startScript(s): "#!/bin/sh\n# Managed by gripen; runs as " + s.User() + ".\n" + s.StartCmd + "\n",
	}
	for _, slot := range []string{"a", "b"} {
		files[filepath.Join(UnitDir, unitFor(s, slot))] = unitFile(s, slot)
	}
	changed := false
	for path, content := range files {
		if old, err := os.ReadFile(path); err == nil && string(old) == content {
			continue
		}
		mode := os.FileMode(0o644)
		if strings.HasSuffix(path, ".sh") {
			mode = 0o755
		}
		if err := writeAtomic(path, []byte(content), mode); err != nil {
			return changed, err
		}
		changed = true
	}
	if changed {
		return true, run("systemctl", "daemon-reload")
	}
	return false, nil
}

func removeUnits(s *api.Site) {
	for _, u := range []string{unitFor(s, "a"), unitFor(s, "b"), s.User() + ".service"} {
		run("systemctl", "disable", "--now", u)
		os.Remove(filepath.Join(UnitDir, u))
	}
	os.Remove(startScript(s))
	os.Remove(envFile(s))
	run("systemctl", "daemon-reload")
}

// envFileContent quotes every value; inside systemd's double quotes only
// \ " ` $ need a backslash.
func envFileContent(env map[string]string) []byte {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	b.WriteString("# Managed by gripen; changes are overwritten.\n")
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", `$`, `\$`)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=\"%s\"\n", k, esc.Replace(env[k]))
	}
	return b.Bytes()
}

// wafBlock is Coraza running the OWASP Core Rule Set (paranoia level 1).
// Response bodies aren't inspected: that roughly halves the memory cost.
func wafBlock(mode string) string {
	engine := "On"
	if mode == "detect" {
		engine = "DetectionOnly"
	}
	return "\t\tcoraza_waf {\n\t\t\tload_owasp_crs\n\t\t\tdirectives `\n" +
		"\t\t\t\tInclude @coraza.conf-recommended\n" +
		"\t\t\t\tInclude @crs-setup.conf.example\n" +
		"\t\t\t\tInclude @owasp_crs/*.conf\n" +
		"\t\t\t\tSecRuleEngine " + engine + "\n" +
		"\t\t\t\tSecResponseBodyAccess Off\n" +
		"\t\t\t\tSecAuditEngine Off\n" +
		"\t\t\t`\n\t\t}\n"
}

// WebSock is where gripen-web listens for Caddy. Its directory belongs to
// the gripen group, which caddy (and only caddy) is added to.
const WebSock = "/run/gripen-web/web.sock"

// sandboxHeaders go on every site response served from the panel's host.
// That host is the panel's origin, and same-origin script could drive the
// panel with the admin's session. The CSP sandbox (without allow-same-origin)
// gives each such page an opaque origin of its own instead: it can run
// scripts and forms, but its requests to /admin are cross-site, so the
// SameSite=Strict session cookie isn't sent and CrossOriginProtection rejects
// them. The cost: on HOST/NAME a site can't use cookies from JavaScript,
// localStorage or service workers, and same-host fetches need CORS. On its
// own domains it runs unrestricted. defer applies this after the app's own
// headers, and + adds to (never replaces) the app's own policy.
const sandboxHeaders = "\theader {\n" +
	"\t\t+Content-Security-Policy \"sandbox allow-downloads allow-forms allow-modals allow-orientation-lock allow-pointer-lock allow-popups allow-popups-to-escape-sandbox allow-presentation allow-scripts allow-top-navigation-by-user-activation\"\n" +
	"\t\t-Service-Worker-Allowed\n" +
	"\t\t-Clear-Site-Data\n" +
	"\t\tdefer\n" +
	"\t}\n"

// siteBody is the inside of a site block: static root, WAF, then the handler.
// prefix is set when the site is served under https://HOST/NAME; sandbox
// when it is served from the panel's host at all.
func siteBody(b *strings.Builder, s *api.Site, waf bool, prefix string, sandbox bool) {
	if s.Type == api.TypeStatic {
		fmt.Fprintf(b, "\troot * %s\n", filepath.Join(siteDir(s.Name), "current", s.PublicDir))
	}
	if sandbox {
		b.WriteString(sandboxHeaders)
	}
	headers := "\t\t\theader_up X-Real-IP {client_ip}\n"
	if prefix != "" {
		headers += "\t\t\theader_up X-Forwarded-Prefix " + prefix + "\n"
	}
	// route keeps directive order explicit, so the WAF always runs first.
	b.WriteString("\troute {\n")
	if waf && s.WAF != "" {
		b.WriteString(wafBlock(s.WAF))
	}
	switch s.Type {
	case api.TypeNode, api.TypePython:
		fmt.Fprintf(b, "\t\treverse_proxy 127.0.0.1:%d {\n%s\t\t}\n", s.LivePort(), headers)
	case api.TypeProxy:
		fmt.Fprintf(b, "\t\treverse_proxy %s {\n%s\t\t}\n", s.Upstream, headers)
	case api.TypeStatic:
		if s.SPA {
			b.WriteString("\t\ttry_files {path} /index.html\n")
		}
		b.WriteString("\t\tfile_server\n")
	}
	b.WriteString("\t}\n")
}

// caddyConfig renders every site. waf says whether the running Caddy has the
// Coraza module; without it WAF settings are left out rather than breaking
// the whole config. With a panel host, that host serves the panel at /admin,
// every site at /NAME, and the site that lists the host as a domain (if any)
// at /.
func caddyConfig(sites []*api.Site, waf bool, panel api.Panel) string {
	sort.Slice(sites, func(i, j int) bool { return sites[i].Name < sites[j].Name })
	var b strings.Builder
	b.WriteString("# Managed by gripen; changes are overwritten.\n")
	var rootSite *api.Site
	for _, s := range sites {
		var doms []string
		for _, d := range s.Domains {
			if d == panel.Host {
				rootSite = s
			} else {
				doms = append(doms, d)
			}
		}
		if len(doms) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n# site: %s\n%s {\n\tencode zstd gzip\n", s.Name, strings.Join(doms, ", "))
		siteBody(&b, s, waf, "", false)
		b.WriteString("}\n")
	}
	if panel.Host == "" {
		return b.String()
	}
	fmt.Fprintf(&b, "\n# this server: the panel, and every site by path\n%s {\n\tencode zstd gzip\n", panel.Host)
	fmt.Fprintf(&b, "\tredir %s %s/\n\thandle %s/* {\n\t\treverse_proxy unix/%s {\n\t\t\theader_up X-Real-IP {client_ip}\n\t\t}\n\t}\n",
		api.PanelPath, api.PanelPath, api.PanelPath, WebSock)
	for _, s := range sites {
		p := "/" + s.Name
		fmt.Fprintf(&b, "\tredir %s %s/\n\thandle_path %s/* {\n", p, p, p)
		siteBody(&b, s, waf, p, true)
		b.WriteString("\t}\n")
	}
	b.WriteString("\thandle {\n")
	if rootSite != nil {
		siteBody(&b, rootSite, waf, "", true)
	} else {
		b.WriteString("\t\trespond \"Nothing here yet.\" 404\n")
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// applyCaddy writes the generated site file, has Caddy validate the whole
// config, and reloads gracefully (open connections finish on the old
// config). A rejected config is rolled back so Caddy keeps the last good one.
func applyCaddy(sites []*api.Site, panel api.Panel) error {
	content := []byte(caddyConfig(sites, wafAvailable(), panel))
	old, _ := os.ReadFile(CaddySites)
	if bytes.Equal(old, content) {
		return nil
	}
	if err := writeAtomic(CaddySites, content, 0o644); err != nil {
		return err
	}
	if err := caddyValidate(); err != nil {
		writeAtomic(CaddySites, old, 0o644)
		return fmt.Errorf("caddy rejected the config: %w", err)
	}
	return run("systemctl", "reload", "caddy")
}

// unitStatus returns systemctl is-active for each unit, in order.
func unitStatus(units []string) []string {
	out := make([]string, len(units))
	if len(units) == 0 {
		return out
	}
	b, _ := exec.Command("systemctl", append([]string{"is-active"}, units...)...).Output()
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	for i := range out {
		out[i] = "unknown"
		if i < len(lines) && lines[i] != "" {
			out[i] = lines[i]
		}
	}
	return out
}
