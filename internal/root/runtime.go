package root

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gripen/internal/api"
)

var nodeMajors = []int{18, 20, 22, 24}

func (s *Server) listRuntimes(w http.ResponseWriter, r *http.Request) {
	var out []api.Runtime
	for _, m := range nodeMajors {
		name := "node-" + strconv.Itoa(m)
		v, err := os.ReadFile(filepath.Join(RuntimeDir, name, ".gripen-version"))
		out = append(out, api.Runtime{Name: name, Version: strings.TrimSpace(string(v)), Installed: err == nil})
	}
	py := api.Runtime{Name: "python3"}
	if b, err := exec.Command("/usr/bin/python3", "-c", "import venv, ensurepip, sys; print(sys.version.split()[0])").Output(); err == nil {
		py.Installed, py.Version = true, strings.TrimSpace(string(b))
	}
	reply(w, append(out, py), nil)
}

func (s *Server) installRuntime(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !api.ValidRuntime(name) {
		reply(w, nil, errors.New("unknown runtime"))
		return
	}
	defer s.lockSite("runtime:" + name)()
	out := &oplog{Writer: newStream(w)}
	var err error
	if name == "python3" {
		err = installPython(out)
	} else {
		major, _ := strconv.Atoi(strings.TrimPrefix(name, "node-"))
		err = installNode(major, out)
	}
	if err != nil {
		out.fail("%v", err)
		return
	}
	// Restart sites on this runtime so they pick up the new binaries.
	s.mu.Lock()
	var units []string
	for _, st := range s.sites {
		if st.Runtime == name && st.HasService() {
			units = append(units, liveUnit(st))
		}
	}
	s.mu.Unlock()
	if len(units) > 0 {
		fmt.Fprintf(out, "Restarting %s\n", strings.Join(units, " "))
		run("systemctl", append([]string{"try-restart"}, units...)...)
	}
	out.ok(name)
}

func installPython(out io.Writer) error {
	cmd := exec.Command("apt-get", "install", "-y", "--no-install-recommends", "python3", "python3-venv", "python3-pip")
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("apt-get: %w (gripen installs Python from your distribution's packages)", err)
	}
	return nil
}

var dl = &http.Client{Timeout: 10 * time.Minute}

// installNode downloads the latest release of a Node major from nodejs.org
// and checks it against SHASUMS256.txt before unpacking.
// ponytail: trusts SHASUMS256.txt over HTTPS; verify its GPG signature
// (SHASUMS256.txt.asc) if HTTPS to nodejs.org isn't trust enough.
func installNode(major int, out io.Writer) error {
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	if arch == "" {
		return fmt.Errorf("no Node builds for %s", runtime.GOARCH)
	}
	base := fmt.Sprintf("https://nodejs.org/dist/latest-v%d.x/", major)
	resp, err := dl.Get(base + "SHASUMS256.txt")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("nodejs.org: %s", resp.Status)
	}
	var file, want string
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 1<<20))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.HasPrefix(f[1], "node-v") && strings.HasSuffix(f[1], "-linux-"+arch+".tar.gz") {
			want, file = f[0], f[1]
		}
	}
	if file == "" {
		return errors.New("no linux build listed in SHASUMS256.txt")
	}
	version := strings.TrimSuffix(strings.TrimPrefix(file, "node-"), "-linux-"+arch+".tar.gz")
	fmt.Fprintf(out, "Downloading %s\n", file)

	tmp, err := os.CreateTemp(filepath.Join(StateDir, "tmp"), "node-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	resp2, err := dl.Get(base + file)
	if err != nil {
		return err
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != 200 {
		return fmt.Errorf("nodejs.org: %s", resp2.Status)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp2.Body, 200<<20)); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("checksum mismatch for %s: got %s, want %s", file, got, want)
	}
	fmt.Fprintln(out, "Checksum OK, unpacking")

	dest := filepath.Join(RuntimeDir, fmt.Sprintf("node-%d", major))
	os.RemoveAll(dest + ".new")
	if err := Extract(tmp, dest+".new"); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dest+".new", ".gripen-version"), []byte(version+"\n"), 0o644); err != nil {
		return err
	}
	os.RemoveAll(dest + ".old")
	os.Rename(dest, dest+".old")
	if err := os.Rename(dest+".new", dest); err != nil {
		os.Rename(dest+".old", dest)
		return err
	}
	os.RemoveAll(dest + ".old")
	fmt.Fprintf(out, "Installed Node %s\n", version)
	return nil
}
