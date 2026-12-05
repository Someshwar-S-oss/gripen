//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gripen/internal/api"
	"gripen/internal/root"
	"gripen/internal/web"
)

const (
	binPath = "/usr/local/bin/gripen"
	sock    = "/run/gripen/root.sock"
	webDir  = "/var/lib/gripen/web"
	webUser = "gripen"
)

func server(cmd string, args []string) error {
	root.Build.Version, root.Build.UpdateKey, root.Build.UpdateURL = version, updateKey, updateURL
	switch cmd {
	case "root":
		return root.Serve(sock, webUser)
	case "update":
		if os.Geteuid() != 0 {
			return errors.New("run as root: sudo gripen update")
		}
		v, err := root.SelfUpdate(context.Background(), os.Stdout)
		if err != nil {
			return err
		}
		root.RestartPanel()
		fmt.Println("Updated to", v)
		return nil
	case "_backup": // internal: run by gripen-root as the site user, tar on stdout
		if len(args) != 1 {
			return errors.New("usage: gripen _backup BASE")
		}
		return root.BackupTar(args[0])
	case "_restore": // internal: run by gripen-root as the site user, backup on fd 3
		if len(args) != 2 {
			return errors.New("usage: gripen _restore RELEASE SHARED")
		}
		return root.RestoreFD(args[0], args[1])
	case "web":
		fs := flag.NewFlagSet("web", flag.ExitOnError)
		listen := fs.String("listen", "", "also serve HTTPS directly on this address, e.g. :2610")
		state := fs.String("state", webDir, "state directory")
		socket := fs.String("socket", sock, "gripen-root socket")
		fs.Parse(args)
		return web.Run(web.Config{Listen: *listen, ProxySocket: root.WebSock, StateDir: *state, Socket: *socket})
	case "install":
		return install(args)
	case "admin-reset":
		return adminReset()
	case "_extract": // internal: run by gripen-root as the site user, upload on fd 3
		if len(args) != 1 {
			return errors.New("usage: gripen _extract DEST")
		}
		return root.ExtractFD(args[0])
	case "_build": // internal: started by gripen-root's systemd-run as the site user, spec on stdin
		return root.BuildExec()
	case "_webstate": // internal: run by install/admin-reset as the gripen user
		if len(args) != 1 {
			return errors.New("usage: gripen _webstate init|reset")
		}
		return webState(args[0])
	}
	return fmt.Errorf("unknown command %q (see gripen help)", cmd)
}

func sh(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

const rootUnit = `# Managed by gripen install.
[Unit]
Description=Gripen privileged agent (root)
After=network.target

[Service]
ExecStart=/usr/local/bin/gripen root
RuntimeDirectory=gripen
RuntimeDirectoryMode=0755
Environment=GOMEMLIMIT=40MiB
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
`

const caddyDropIn = `# Managed by gripen install.
[Service]
RuntimeDirectory=caddy
RuntimeDirectoryMode=0750
`

func install(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	listen := fs.String("listen", ":2610", "direct panel HTTPS address; empty for none (default when --domain is set)")
	domain := fs.String("domain", "", "this server's DNS name: panel at https://DOMAIN/admin, sites at https://DOMAIN/SITE")
	fs.Parse(args)
	listenSet := false
	fs.Visit(func(f *flag.Flag) { listenSet = listenSet || f.Name == "listen" })
	if *domain != "" && !listenSet {
		*listen = ""
	}
	if os.Geteuid() != 0 {
		return errors.New("run as root: sudo gripen install")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("systemd is required")
	}
	step := func(s string) { fmt.Println("→", s) }

	if _, err := exec.LookPath("apt-get"); err != nil {
		return errors.New("gripen install needs a Debian or Ubuntu system (apt-get)")
	}
	if err := sh("apt-get", "update", "-q"); err != nil {
		return err
	}
	if needCaddy() {
		step("Installing Caddy from the official Caddy repository")
		if err := installCaddy(); err != nil {
			return err
		}
	}
	var missing []string
	for bin, pkg := range map[string]string{"git": "git", "ssh": "openssh-client", "nft": "nftables"} {
		if _, err := exec.LookPath(bin); err != nil {
			missing = append(missing, pkg)
		}
	}
	if len(missing) > 0 {
		step("Installing " + strings.Join(missing, ", "))
		if err := sh("apt-get", append([]string{"install", "-y", "-q", "--no-install-recommends"}, missing...)...); err != nil {
			fmt.Println("  warning:", err)
		}
	}
	step("Tuning for a small server (journald limits, swap)")
	tuneSmallServer()

	step("Creating the gripen service user")
	if _, err := user.Lookup(webUser); err != nil {
		if err := sh("useradd", "--system", "--no-create-home", "--home-dir", webDir, "--shell", "/usr/sbin/nologin", webUser); err != nil {
			return err
		}
	}
	u, err := user.Lookup(webUser)
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	for _, d := range []struct {
		p string
		m os.FileMode
	}{{"/var/lib/gripen", 0o755}, {"/var/lib/gripen/root", 0o700}, {webDir, 0o700}} {
		if err := os.MkdirAll(d.p, d.m); err != nil {
			return err
		}
		os.Chmod(d.p, d.m)
	}

	step("Installing " + binPath)
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	if exe != binPath {
		if err := copyFile(exe, binPath); err != nil {
			return err
		}
	}

	step("Writing systemd units and Caddy config")
	if b, err := os.ReadFile(root.CaddyMain); err == nil && !strings.HasPrefix(string(b), "# Managed by gripen") {
		if _, err := os.Stat(root.CaddyMain + ".orig"); err != nil {
			os.WriteFile(root.CaddyMain+".orig", b, 0o644)
			fmt.Println("  saved your previous Caddyfile as", root.CaddyMain+".orig")
		}
	}
	files := []struct {
		path, content string
	}{
		{"/etc/systemd/system/gripen-root.service", rootUnit},
		{root.WebUnitFile, root.WebUnit(*listen)},
		{"/etc/systemd/system/caddy.service.d/gripen.conf", caddyDropIn},
		{root.CaddyMain, root.CaddyMainContent},
	}
	for _, f := range files {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(f.path, []byte(f.content), 0o644); err != nil {
			return err
		}
	}
	if _, err := os.Stat(root.CaddyGlobal); err != nil {
		os.WriteFile(root.CaddyGlobal, []byte("# Managed by gripen.\n"), 0o644)
	}
	if _, err := os.Stat(root.CaddySites); err != nil {
		os.WriteFile(root.CaddySites, []byte("# Managed by gripen; changes are overwritten.\n"), 0o644)
	}

	step("Creating the panel certificate")
	if err := chownTree(webDir, uid, gid); err != nil {
		return err
	}
	ws, err := asWebUser(uid, gid, "init")
	if err != nil {
		return err
	}
	pin, token := ws.Pin, ws.Token

	// Caddy reaches the panel over gripen-web's socket, whose directory
	// belongs to the gripen group.
	if err := sh("usermod", "-aG", webUser, "caddy"); err != nil {
		return err
	}

	step("Starting services")
	for _, args := range [][]string{
		{"daemon-reload"},
		{"enable", "caddy", "gripen-root", "gripen-web"},
		{"restart", "caddy"},
		{"restart", "gripen-root"},
		{"restart", "gripen-web"},
	} {
		if err := sh("systemctl", args...); err != nil {
			return err
		}
	}

	if *domain != "" {
		step("Pointing Caddy at " + *domain)
		if err := setPanel(api.Panel{Host: *domain, Port: *listen != ""}); err != nil {
			return err
		}
	}
	fmt.Printf("\nGripen is running.\n\n")
	printPanelURL(*domain, *listen, token, pin)
	return nil
}

func adminReset() error {
	if os.Geteuid() != 0 {
		return errors.New("run as root: sudo gripen admin-reset")
	}
	u, err := user.Lookup(webUser)
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	// Stopped first, so the running panel can't write its old state back.
	if err := sh("systemctl", "stop", "gripen-web"); err != nil {
		return err
	}
	if err := chownTree(webDir, uid, gid); err != nil {
		return err
	}
	ws, err := asWebUser(uid, gid, "reset")
	if err != nil {
		return err
	}
	token := ws.Token
	if err := sh("systemctl", "start", "gripen-web"); err != nil {
		return err
	}
	var p api.Panel
	api.NewClient(sock).Do(context.Background(), "admin-reset", "GET", "/panel", nil, &p)
	listen := ""
	if p.Port {
		listen = ":2610"
	}
	fmt.Println("Admin account removed.")
	printPanelURL(p.Host, listen, token, "")
	return nil
}

// setPanel tells gripen-root the server's address, waiting for it to start.
func setPanel(p api.Panel) error {
	c := api.NewClient(sock)
	var err error
	for range 20 {
		if err = c.Do(context.Background(), "install", "PUT", "/panel", p, nil); err == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return err
}

func printPanelURL(domain, listen, token, pin string) {
	path := api.PanelPath + "/"
	if token != "" {
		path += "setup?token=" + token
	}
	if domain != "" {
		fmt.Printf("  Panel:         https://%s%s\n", domain, path)
		fmt.Printf("                 Caddy gets a Let's Encrypt certificate for it; ports 80 and 443 must be reachable.\n")
	}
	if listen == "" {
		fmt.Println()
		return
	}
	host := "SERVER_IP"
	if domain != "" {
		host = domain
	} else if ips := web.PublicIPs(); len(ips) > 0 {
		host = ips[0].String()
	}
	port := listen[strings.LastIndex(listen, ":")+1:]
	fmt.Printf("  Direct:        https://%s:%s%s\n", host, port, path)
	if pin != "" {
		fmt.Printf("                 Self-signed certificate, SHA-256 %s\n", pin)
	}
	fmt.Printf("  Port closed?   ssh -L %s:127.0.0.1:%s you@%s, then open https://127.0.0.1:%s%s\n\n", port, port, host, port, api.PanelPath+"/")
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// chownTree hands dir to the gripen user (files from older versions may be
// root's). gripen-web owns dir and may be compromised, so the walk goes
// through os.Root: a directory swapped for a symlink mid-walk can't lead
// root's chown outside dir.
func chownTree(dir string, uid, gid int) error {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	return fs.WalkDir(r.FS(), ".", func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return r.Lchown(p, uid, gid)
	})
}

// webStateResult is what `gripen _webstate` reports back to root.
type webStateResult struct {
	Pin   string `json:"pin,omitempty"`
	Token string `json:"token,omitempty"`
}

// asWebUser runs `gripen _webstate OP` as the gripen user, so root never
// creates or rewrites files in the directory gripen-web owns (a planted
// symlink there would otherwise redirect root's write).
func asWebUser(uid, gid int, op string) (webStateResult, error) {
	var res webStateResult
	cmd := exec.Command(binPath, "_webstate", op)
	cmd.Dir = webDir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + webDir}
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}}
	out, err := cmd.Output()
	if err != nil {
		return res, fmt.Errorf("gripen _webstate %s: %w", op, err)
	}
	return res, json.Unmarshal(out, &res)
}

// webState is the body of `gripen _webstate`: init makes the panel
// certificate and, without an admin, a setup token; reset removes the admin
// and makes a setup token.
func webState(op string) error {
	if os.Geteuid() == 0 {
		return errors.New("_webstate must not run as root")
	}
	var res webStateResult
	switch op {
	case "init":
		certFile, _, err := web.EnsureCert(webDir)
		if err != nil {
			return err
		}
		if res.Pin, err = web.CertPin(certFile); err != nil {
			return err
		}
		if !web.HasAdmin(webDir) {
			if res.Token, err = web.NewSetupToken(webDir); err != nil {
				return err
			}
		}
	case "reset":
		var err error
		if res.Token, err = web.ResetAdmin(webDir); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown _webstate op %q", op)
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}
