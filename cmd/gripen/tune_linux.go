//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// needCaddy: missing, or older than 2.7 (no client_ip / trusted proxy
// support). A WAF build installed by gripen (dpkg-diverted) is left alone.
func needCaddy() bool {
	out, err := exec.Command("caddy", "version").Output()
	if err != nil {
		return true
	}
	if _, err := os.Stat("/usr/bin/caddy.default"); err == nil {
		return false
	}
	v := strings.TrimPrefix(strings.Fields(string(out) + " ")[0], "v")
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return true
	}
	major, _ := strconv.Atoi(parts[0])
	minor, _ := strconv.Atoi(parts[1])
	return major < 2 || major == 2 && minor < 7
}

// installCaddy adds Caddy's signed apt repository (distribution packages
// are often years old) and installs or upgrades caddy from it.
func installCaddy() error {
	c := &http.Client{Timeout: 30 * time.Second}
	resp, err := c.Get("https://dl.cloudsmith.io/public/caddy/stable/gpg.key")
	if err != nil {
		return err
	}
	key, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || !strings.Contains(string(key), "BEGIN PGP PUBLIC KEY BLOCK") {
		return fmt.Errorf("couldn't fetch Caddy's repository key (%v)", err)
	}
	os.MkdirAll("/etc/apt/keyrings", 0o755)
	if err := os.WriteFile("/etc/apt/keyrings/caddy-stable.asc", key, 0o644); err != nil {
		return err
	}
	src := "deb [signed-by=/etc/apt/keyrings/caddy-stable.asc] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main\n"
	if err := os.WriteFile("/etc/apt/sources.list.d/caddy-stable.list", []byte(src), 0o644); err != nil {
		return err
	}
	if err := sh("apt-get", "update", "-q"); err != nil {
		return err
	}
	return sh("apt-get", "install", "-y", "-q", "caddy")
}

const journaldConf = `# Managed by gripen: keep logs from filling a small disk.
[Journal]
SystemMaxUse=200M
SystemKeepFree=1G
MaxRetentionSec=1month
`

// tuneSmallServer caps journald and, on machines under 4 GB without swap,
// adds zram (compressed RAM swap) with a disk swapfile behind it. Builds on
// a 1 GB server need the headroom. Failures are reported, not fatal.
func tuneSmallServer() {
	os.MkdirAll("/etc/systemd/journald.conf.d", 0o755)
	if b, _ := os.ReadFile("/etc/systemd/journald.conf.d/gripen.conf"); string(b) != journaldConf {
		os.WriteFile("/etc/systemd/journald.conf.d/gripen.conf", []byte(journaldConf), 0o644)
		sh("systemctl", "restart", "systemd-journald")
	}
	mem := meminfo()
	if mem["SwapTotal"] > 0 || mem["MemTotal"] > 4<<20 {
		return
	}
	zram := false
	if exec.Command("modprobe", "zram").Run() == nil {
		if err := sh("apt-get", "install", "-y", "-q", "--no-install-recommends", "zram-tools"); err == nil {
			os.WriteFile("/etc/default/zramswap", []byte("# Managed by gripen\nALGO=zstd\nPERCENT=50\nPRIORITY=100\n"), 0o644)
			zram = sh("systemctl", "restart", "zramswap") == nil
			sh("systemctl", "enable", "zramswap")
		}
	}
	if _, err := os.Stat("/swapfile"); err != nil {
		size := fmt.Sprintf("%dM", min(max(mem["MemTotal"]>>10, 1024), 2048))
		ok := sh("fallocate", "-l", size, "/swapfile") == nil && os.Chmod("/swapfile", 0o600) == nil &&
			sh("mkswap", "/swapfile") == nil && sh("swapon", "-p", "10", "/swapfile") == nil
		if ok {
			if f, err := os.OpenFile("/etc/fstab", os.O_APPEND|os.O_WRONLY, 0); err == nil {
				fmt.Fprintln(f, "/swapfile none swap sw,pri=10 0 0 # added by gripen")
				f.Close()
			}
		} else {
			os.Remove("/swapfile")
		}
	}
	if zram {
		// zram is cheap to swap to, so let the kernel use it before dropping cache.
		os.WriteFile("/etc/sysctl.d/90-gripen.conf", []byte("# Managed by gripen\nvm.swappiness = 100\n"), 0o644)
		sh("sysctl", "-q", "-p", "/etc/sysctl.d/90-gripen.conf")
	}
}

func meminfo() map[string]uint64 {
	out := map[string]uint64{}
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), ":")
		if fs := strings.Fields(v); len(fs) > 0 {
			out[k], _ = strconv.ParseUint(fs[0], 10, 64)
		}
	}
	return out
}
