// Package api holds the types and validation shared by gripen-web and
// gripen-root, plus the client gripen-web uses to reach gripen-root.
//
// gripen-root re-validates everything it receives: gripen-web is treated as
// possibly compromised, so nothing here is trusted just because web sent it.
package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	TypeNode   = "node"
	TypePython = "python"
	TypeStatic = "static"
	TypeProxy  = "proxy"
)

type Site struct {
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Domains    []string  `json:"domains"`
	Port       int       `json:"port,omitempty"`        // node/python: internal port, assigned by root
	Runtime    string    `json:"runtime,omitempty"`     // node-22, python3
	StartCmd   string    `json:"start_cmd,omitempty"`   // runs as the site user
	InstallCmd string    `json:"install_cmd,omitempty"` // runs as the site user in each new release
	Upstream   string    `json:"upstream,omitempty"`    // proxy: host:port
	PublicDir  string    `json:"public_dir,omitempty"`  // static: subdirectory of the release
	SPA        bool      `json:"spa,omitempty"`
	MemoryMB   int       `json:"memory_mb,omitempty"`
	Created    time.Time `json:"created"`

	// Deploy behaviour (node/python).
	ZeroDowntime bool   `json:"zero_downtime,omitempty"` // start new slot, switch, then stop old
	HealthPath   string `json:"health_path,omitempty"`   // HTTP path that must answer < 400; empty = TCP check

	// Git source. Empty Repo means uploads only. InstallCmd doubles as the
	// build command for git sites.
	Repo       string `json:"repo,omitempty"`
	Branch     string `json:"branch,omitempty"`
	AutoDeploy string `json:"auto_deploy,omitempty"` // on push: "", "live" or "stage"

	WAF string `json:"waf,omitempty"` // Coraza + OWASP CRS: "", "detect" or "block"

	// Owned by root; ignored when sent by web.
	AltPort  int               `json:"alt_port,omitempty"` // port of slot b
	Slot     string            `json:"slot,omitempty"`     // live slot: "a" or "b"
	Schedule *Schedule         `json:"schedule,omitempty"`
	Notes    map[string]string `json:"notes,omitempty"` // release ID -> source description
	Events   []Event           `json:"events,omitempty"`

	// Filled in by root on read, never stored.
	Status    string    `json:"status,omitempty"`
	Current   string    `json:"current,omitempty"`
	Releases  []Release `json:"releases,omitempty"`
	DeployKey string    `json:"deploy_key,omitempty"` // public half, for read-only repo access
	Restarts  int       `json:"restarts,omitempty"`   // automatic restarts of the live unit (crashes)
}

type Release struct {
	ID        string `json:"id"`
	Current   bool   `json:"current"`
	Note      string `json:"note,omitempty"`
	Scheduled bool   `json:"scheduled,omitempty"`
}

// Schedule makes a staged release go live at a set time.
type Schedule struct {
	Release string    `json:"release"`
	At      time.Time `json:"at"`
}

// Event is one line of a site's deploy history, shown in the panel.
type Event struct {
	At  time.Time `json:"at"`
	OK  bool      `json:"ok"`
	Msg string    `json:"msg"`
}

// LivePort is the port Caddy should send traffic to.
func (s Site) LivePort() int {
	if s.Slot == "b" {
		return s.AltPort
	}
	return s.Port
}

type Security struct {
	Caddy    string `json:"caddy"`
	WAF      bool   `json:"waf"`      // Caddy has the Coraza module
	Fail2ban string `json:"fail2ban"` // "", "installed", "running"
	Jails    []Jail `json:"jails"`
}

type Jail struct {
	Name   string   `json:"name"`
	Banned []string `json:"banned"`
}

type Runtime struct {
	Name      string `json:"name"` // node-22, python3
	Version   string `json:"version,omitempty"`
	Installed bool   `json:"installed"`
}

// User and unit name for a site. One system account per site.
func (s Site) User() string { return "gs-" + s.Name }

func (s Site) HasService() bool { return s.Type == TypeNode || s.Type == TypePython }

var (
	reName    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,23}$`)
	reLabel   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reRuntime = regexp.MustCompile(`^(node-(1[89]|[2-9][0-9])|python3)$`)
	reEnvKey  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	reRelID   = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}$`)
	rePubDir  = regexp.MustCompile(`^[A-Za-z0-9._/-]{0,200}$`)
	reHealth  = regexp.MustCompile(`^/[A-Za-z0-9._~/?=&%-]{0,200}$`)
	// https://host/path or git@host:path only: no ext:: or file:// transports, no leading "-".
	reRepo   = regexp.MustCompile(`^(https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[A-Za-z0-9._~/-]+|git@[A-Za-z0-9.-]+:[A-Za-z0-9._~/-]+)$`)
	reBranch = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,100}$`)
)

// InternalHost reports outbound targets no setting should point at: the
// cloud metadata service (169.254.169.254 and the rest of link-local),
// unspecified and multicast addresses.
func InternalHost(h string) bool {
	h = strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
	if h == "metadata.google.internal" || h == "metadata" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast())
}

func ValidName(n string) bool       { return reName.MatchString(n) && !strings.HasSuffix(n, "-") }
func ValidReleaseID(id string) bool { return reRelID.MatchString(id) }
func ValidRuntime(r string) bool    { return reRuntime.MatchString(r) }

// ValidDomain accepts lowercase DNS names with at least two labels, plus a
// single leading "*." wildcard label.
func ValidDomain(d string) bool {
	if len(d) > 253 {
		return false
	}
	d = strings.TrimPrefix(d, "*.")
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !reLabel.MatchString(l) {
			return false
		}
	}
	return true
}

// SafeCmd rejects anything that could break out of the single line it is
// written into (newlines would inject unit-file or script directives).
func SafeCmd(s string) bool {
	if len(s) > 1000 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Normalize trims and validates a site in place. Port, Created and the
// read-only fields are root's business and are not checked here.
func (s *Site) Normalize() error {
	s.Name = strings.TrimSpace(s.Name)
	if !ValidName(s.Name) {
		return errors.New("name: 1-24 chars, lowercase letters, digits and dashes, starting with a letter")
	}
	if s.Name == "admin" {
		return errors.New(`"admin" is reserved for the panel's address`)
	}
	seen := map[string]bool{}
	var doms []string
	for _, d := range s.Domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d == "" || seen[d] {
			continue
		}
		if !ValidDomain(d) {
			return fmt.Errorf("invalid domain %q", d)
		}
		seen[d] = true
		doms = append(doms, d)
	}
	if len(doms) > 20 {
		return errors.New("at most 20 domains per site")
	}
	s.Domains = doms
	s.StartCmd = strings.TrimSpace(s.StartCmd)
	s.InstallCmd = strings.TrimSpace(s.InstallCmd)
	if !SafeCmd(s.StartCmd) || !SafeCmd(s.InstallCmd) {
		return errors.New("commands must be a single line without control characters")
	}
	if s.MemoryMB == 0 {
		s.MemoryMB = 256
	}
	if s.MemoryMB < 32 || s.MemoryMB > 16384 {
		return errors.New("memory limit must be 32-16384 MB")
	}
	if s.HealthPath = strings.TrimSpace(s.HealthPath); s.HealthPath != "" && !reHealth.MatchString(s.HealthPath) {
		return errors.New("health check path must start with / and contain only URL-safe characters")
	}
	if s.WAF != "" && s.WAF != "detect" && s.WAF != "block" {
		return errors.New("WAF mode must be off, detect or block")
	}
	s.Repo, s.Branch = strings.TrimSpace(s.Repo), strings.TrimSpace(s.Branch)
	if s.Repo == "" {
		s.Branch, s.AutoDeploy = "", ""
	} else {
		if !reRepo.MatchString(s.Repo) || strings.Contains(s.Repo, "..") {
			return errors.New("repository must look like https://github.com/you/app or git@github.com:you/app.git")
		}
		if InternalHost(repoHost(s.Repo)) {
			return errors.New("repository host can't be a link-local or metadata address")
		}
		if s.Branch == "" {
			s.Branch = "main"
		}
		if !reBranch.MatchString(s.Branch) || strings.HasPrefix(s.Branch, "-") || strings.Contains(s.Branch, "..") {
			return errors.New("invalid branch name")
		}
		if s.AutoDeploy != "" && s.AutoDeploy != "live" && s.AutoDeploy != "stage" {
			return errors.New("auto-deploy must be off, live or stage")
		}
	}

	switch s.Type {
	case TypeNode, TypePython:
		if !ValidRuntime(s.Runtime) || (s.Type == TypeNode) != strings.HasPrefix(s.Runtime, "node-") {
			return errors.New("pick a runtime that matches the site type")
		}
		if s.StartCmd == "" {
			return errors.New("start command is required")
		}
		s.Upstream, s.PublicDir, s.SPA = "", "", false
	case TypeStatic:
		s.PublicDir = strings.Trim(strings.TrimSpace(s.PublicDir), "/")
		if s.PublicDir != "" && (!rePubDir.MatchString(s.PublicDir) || path.Clean(s.PublicDir) != s.PublicDir || strings.HasPrefix(s.PublicDir, "..")) {
			return errors.New("public directory must be a plain relative path like dist or build/web")
		}
		s.Runtime, s.StartCmd, s.Upstream, s.Port, s.ZeroDowntime, s.HealthPath = "", "", "", 0, false, ""
	case TypeProxy:
		host, port, err := net.SplitHostPort(strings.TrimSpace(s.Upstream))
		p, perr := strconv.Atoi(port)
		if err != nil || perr != nil || p < 1 || p > 65535 || (net.ParseIP(host) == nil && !ValidDomain(host) && host != "localhost") {
			return errors.New("upstream must be host:port, e.g. 127.0.0.1:8080")
		}
		if InternalHost(host) {
			return errors.New("upstream can't be a link-local or metadata address")
		}
		s.Upstream = net.JoinHostPort(host, port)
		s.Runtime, s.StartCmd, s.InstallCmd, s.PublicDir, s.SPA, s.Port = "", "", "", "", false, 0
		s.Repo, s.Branch, s.AutoDeploy, s.ZeroDowntime, s.HealthPath = "", "", "", false, ""
	default:
		return errors.New("unknown site type")
	}
	return nil
}

// repoHost is the host part of a repository URL that matched reRepo.
func repoHost(repo string) string {
	if rest, ok := strings.CutPrefix(repo, "git@"); ok {
		h, _, _ := strings.Cut(rest, ":")
		return h
	}
	rest := strings.TrimPrefix(repo, "https://")
	h, _, _ := strings.Cut(rest, "/")
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func ValidateEnv(env map[string]string) error {
	if len(env) > 200 {
		return errors.New("too many variables")
	}
	for k, v := range env {
		if !reEnvKey.MatchString(k) {
			return fmt.Errorf("invalid variable name %q", k)
		}
		if len(v) > 8192 || strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("value of %s must be a single line", k)
		}
	}
	return nil
}

// ParseEnv reads KEY=VALUE lines; blank lines and # comments are skipped.
func ParseEnv(text string) (map[string]string, error) {
	env := map[string]string{}
	for i, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected KEY=VALUE", i+1)
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		env[strings.TrimSpace(k)] = v
	}
	return env, ValidateEnv(env)
}

// Long operations (deploys, runtime installs) stream plain text; the final
// line is one of these.
const (
	StreamOK   = "gripen: ok "
	StreamFail = "gripen: error: "
)

// StreamResult copies streamed output to w and returns the payload of the
// final ok line, or the error from the final error line.
func StreamResult(r io.Reader, w io.Writer) (string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if id, ok := strings.CutPrefix(line, StreamOK); ok {
			return id, nil
		}
		if msg, ok := strings.CutPrefix(line, StreamFail); ok {
			return "", errors.New(msg)
		}
		fmt.Fprintln(w, line)
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", errors.New("operation ended without a result (connection lost?)")
}

// Client talks HTTP to gripen-root over its unix socket.
type Client struct{ hc *http.Client }

func NewClient(sock string) *Client {
	return &Client{hc: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
		MaxIdleConns: 4,
	}}}
}

// Do sends in as JSON (if non-nil) and decodes the reply into out (if non-nil).
// actor is the panel user, recorded in root's audit log.
func (c *Client) Do(ctx context.Context, actor, method, p string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = strings.NewReader(string(b))
	}
	resp, err := c.Raw(ctx, actor, method, p, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		_, err = io.Copy(io.Discard, resp.Body)
		return err
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Raw sends body as-is and returns the response for streaming. Non-2xx
// replies are turned into errors carrying root's message.
func (c *Client) Raw(ctx context.Context, actor, method, p string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://root"+p, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Gripen-Actor", actor)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gripen-root unreachable: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, errors.New(strings.TrimSpace(string(msg)))
	}
	return resp, nil
}
