// Command gripen is the whole project in one binary: the two server
// processes, the installer, and the laptop-side deploy client.
package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gripen/internal/api"
)

// Set with -ldflags "-X main.version=v0.3.0 -X main.updateKey=... -X main.updateURL=https://...".
var (
	version   = "dev"
	updateKey = ""
	updateURL = ""
)

const usage = `gripen - a lightweight, Docker-free hosting panel for small servers

From your laptop or CI (token from the site page):
  gripen deploy   [flags] [dir]       pack dir (default .) and deploy it
  gripen build    [flags]             build the site's git branch on the server
  gripen rollback [flags] [release]   make a release live: the one before, or the given one
  gripen cancel   [flags]             cancel a scheduled go-live
  gripen releases [flags]             list releases
  gripen logs     [flags] [-n 200]    recent app logs

  --stage        deploy/build: keep the release staged, don't go live
  --at TIME      deploy/build/rollback: go live at TIME, e.g. 2026-12-24T03:00:00Z
                 or "2026-12-24 03:00" (your local time)

  gripen link     [flags]             connect this folder to a site: writes .gripen.json
                                      here and stores the token for you
  --url  panel URL, e.g. https://panel.example.com/admin  (env GRIPEN_URL)
  --site site name                                        (env GRIPEN_SITE)
  --pin  certificate SHA-256, only for a self-signed panel (env GRIPEN_PIN)
  --dir  link: the folder deploy uploads by default, e.g. dist
  token                                                   (env GRIPEN_TOKEN)

  Flags win, then the nearest .gripen.json, then the environment. The token
  stored by gripen link wins over GRIPEN_TOKEN, which is meant for CI.

On the server, as root:
  gripen install [--domain NAME]    install Caddy, both services and the panel
                 [--listen :2610]   also serve the panel directly on a port
  gripen admin-reset                remove the admin account, print a new setup link
  gripen update                     install the latest signed release

Publishing releases (on your machine):
  gripen keygen KEYFILE                          create a signing key; prints the public key
  gripen sign --key KEYFILE --version vX.Y.Z --out DIR linux-amd64=./gripen [linux-arm64=./gripen-arm64]
  gripen root | web                 the two services (started by systemd)
  gripen version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "deploy", "build", "rollback", "cancel", "releases", "logs":
		err = client(cmd, args)
	case "link":
		err = link(args)
	case "keygen":
		err = keygen(args)
	case "sign":
		err = sign(args)
	case "version", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		err = server(cmd, args)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gripen:", err)
		os.Exit(1)
	}
}

func client(cmd string, args []string) error {
	proj, projDir, err := findProject()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	panel := fs.String("url", firstSet(proj.URL, os.Getenv("GRIPEN_URL")), "panel URL")
	site := fs.String("site", firstSet(proj.Site, os.Getenv("GRIPEN_SITE")), "site name")
	pin := fs.String("pin", firstSet(proj.Pin, os.Getenv("GRIPEN_PIN")), "panel certificate SHA-256")
	all := fs.Bool("all", false, "deploy: also upload node_modules, .venv and .env files")
	n := fs.Int("n", 200, "logs: number of lines")
	stage := fs.Bool("stage", false, "stage the release without going live")
	at := fs.String("at", "", "schedule the go-live")
	fs.Parse(args)
	q := ""
	switch {
	case *at != "":
		t, err := parseAt(*at)
		if err != nil {
			return err
		}
		q = "?at=" + url.QueryEscape(t.UTC().Format(time.RFC3339))
	case *stage:
		q = "?stage=1"
	}
	var missing []string
	for k, v := range map[string]string{"--url": *panel, "--site": *site} {
		if v == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing %s: run gripen link in your project, or see gripen help", strings.Join(missing, ", "))
	}
	token := firstSet(storedToken(*panel, *site), os.Getenv("GRIPEN_TOKEN"))
	if token == "" {
		return fmt.Errorf("no deploy token for %s on %s: run gripen link, or set GRIPEN_TOKEN", *site, *panel)
	}
	hc := httpClient(*pin)
	base := strings.TrimRight(*panel, "/") + "/api/sites/" + url.PathEscape(*site)
	call := func(method, path string, body io.Reader) (*http.Response, error) {
		req, err := http.NewRequest(method, base+path, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := hc.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode/100 != 2 {
			defer resp.Body.Close()
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return nil, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
		}
		return resp, nil
	}

	switch cmd {
	case "deploy":
		dir := fs.Arg(0)
		if dir == "" && proj.Dir != "" {
			dir = filepath.Join(projDir, proj.Dir)
		}
		if dir == "" {
			dir = "."
		}
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
		pr, pw := io.Pipe()
		go func() { pw.CloseWithError(packDir(dir, *all, pw)) }()
		fmt.Printf("Uploading %s to %s\n", dir, *site)
		start := time.Now()
		resp, err := call("POST", "/deploy"+q, pr)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		id, err := api.StreamResult(resp.Body, os.Stdout)
		if err != nil {
			return err
		}
		fmt.Printf("Done in %s. Release: %s\n", time.Since(start).Round(time.Second), id)
	case "build":
		resp, err := call("POST", "/build"+q, nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		id, err := api.StreamResult(resp.Body, os.Stdout)
		if err != nil {
			return err
		}
		fmt.Println("Release:", id)
	case "cancel":
		resp, err := call("DELETE", "/schedule", nil)
		if err != nil {
			return err
		}
		resp.Body.Close()
		fmt.Println("Scheduled go-live cancelled.")
	case "rollback":
		body, _ := json.Marshal(map[string]string{"release": fs.Arg(0)})
		resp, err := call("POST", "/rollback"+q, strings.NewReader(string(body)))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var out struct{ Current, Scheduled string }
		json.NewDecoder(resp.Body).Decode(&out)
		if out.Scheduled != "" {
			fmt.Println("Scheduled release:", out.Scheduled)
		} else {
			fmt.Println("Live release:", out.Current)
		}
	case "releases":
		resp, err := call("GET", "", nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var s api.Site
		if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
			return err
		}
		fmt.Printf("%s (%s) %s\n", s.Name, s.Status, strings.Join(s.Domains, ", "))
		for _, r := range s.Releases {
			mark := " "
			switch {
			case r.Current:
				mark = "*"
			case r.Scheduled:
				mark = "@"
			}
			fmt.Println(mark, r.ID, r.Note)
		}
		if s.Schedule != nil {
			fmt.Printf("@ goes live at %s\n", s.Schedule.At.Local().Format(time.RFC1123))
		}
	case "logs":
		resp, err := call("GET", fmt.Sprintf("/logs?n=%d", *n), nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		io.Copy(os.Stdout, resp.Body)
	}
	return nil
}

// parseAt accepts RFC 3339 or a local "2006-01-02 15:04".
func parseAt(v string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	for _, layout := range []string{"2006-01-02 15:04", "2006-01-02T15:04"} {
		if t, err := time.ParseInLocation(layout, v, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("--at %q: use 2026-12-24T03:00:00Z or \"2026-12-24 03:00\"", v)
}

// httpClient pins the panel's self-signed certificate when pin is set, and
// does normal verification otherwise.
func httpClient(pin string) *http.Client {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if pin != "" {
		want := strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(pin, "sha256:"), ":", ""))
		cfg.InsecureSkipVerify = true // the pin check below replaces CA verification
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("server sent no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if got := hex.EncodeToString(sum[:]); got != want {
				return fmt.Errorf("certificate fingerprint %s doesn't match --pin; wrong pin, or the connection is being intercepted", got)
			}
			return nil
		}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}}
}

// packDir streams dir as a .tar.gz. Dependency folders and secrets are left
// out unless all is set: the server installs dependencies itself.
func packDir(dir string, all bool, w io.Writer) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	skip := func(name string) bool {
		switch {
		case name == ".git" || name == "__pycache__" || name == ".DS_Store":
			return true
		case all:
			return false
		}
		return name == "node_modules" || name == ".venv" || name == ".env" || strings.HasPrefix(name, ".env.")
	}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil || rel == "." {
			return err
		}
		if skip(d.Name()) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		link := ""
		if d.Type()&fs.ModeSymlink != 0 {
			if link, err = os.Readlink(p); err != nil {
				return err
			}
			link = filepath.ToSlash(link)
		}
		hdr, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		hdr.Name = filepath.ToSlash(rel)
		if d.IsDir() {
			hdr.Name += "/"
		}
		hdr.Uid, hdr.Gid, hdr.Uname, hdr.Gname = 0, 0, "", ""
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	})
	if err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}
