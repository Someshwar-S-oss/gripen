package root

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"gripen/internal/api"
)

// Build is set by main from -ldflags. Without UpdateKey and UpdateURL,
// self-update is off.
var Build struct {
	Version   string
	UpdateKey string // base64 ed25519 public key
	UpdateURL string // base URL holding manifest.json, manifest.json.sig and the binaries
}

const BinPath = "/usr/local/bin/gripen"

// Manifest is what a release publishes, signed as a whole: the signature
// covers the exact bytes of manifest.json, and the manifest pins each
// binary by SHA-256 and size. A version that isn't newer is refused, so an
// old signed manifest can't be replayed to downgrade.
type Manifest struct {
	Version string                  `json:"version"`
	Files   map[string]ManifestFile `json:"files"` // "linux-amd64" -> file
}

type ManifestFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

var updClient = &http.Client{Timeout: 10 * time.Minute}

func fetch(ctx context.Context, url string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := updClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is larger than expected", url)
	}
	return b, err
}

// latestManifest downloads and verifies the signed manifest.
func latestManifest(ctx context.Context) (*Manifest, error) {
	if Build.UpdateKey == "" || Build.UpdateURL == "" {
		return nil, errors.New("this build has no update key; build with -ldflags to enable updates")
	}
	key, err := base64.StdEncoding.DecodeString(Build.UpdateKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("bad built-in update key")
	}
	base := strings.TrimRight(Build.UpdateURL, "/")
	body, err := fetch(ctx, base+"/manifest.json", 64<<10)
	if err != nil {
		return nil, err
	}
	sigB64, err := fetch(ctx, base+"/manifest.json.sig", 1<<10)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigB64)))
	if err != nil || !ed25519.Verify(key, body, sig) {
		return nil, errors.New("manifest signature is invalid: refusing to update")
	}
	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	return &m, nil
}

var updCache struct {
	sync.Mutex
	at   time.Time
	info api.UpdateInfo
}

func checkUpdate(ctx context.Context, force bool) api.UpdateInfo {
	updCache.Lock()
	defer updCache.Unlock()
	if !force && time.Since(updCache.at) < time.Hour {
		return updCache.info
	}
	info := api.UpdateInfo{Current: Build.Version, Configured: Build.UpdateKey != "" && Build.UpdateURL != ""}
	if info.Configured {
		if m, err := latestManifest(ctx); err != nil {
			info.Error = err.Error()
		} else {
			info.Latest, info.Available = m.Version, api.NewerVersion(m.Version, Build.Version)
		}
	}
	updCache.at, updCache.info = time.Now(), info
	return info
}

func (s *Server) updateInfo(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	reply(w, checkUpdate(ctx, r.URL.Query().Get("check") == "1"), nil)
}

// SelfUpdate installs the latest signed release over BinPath and restarts
// the panel. It's used by the panel and by `sudo gripen update`.
func SelfUpdate(ctx context.Context, w io.Writer) (string, error) {
	m, err := latestManifest(ctx)
	if err != nil {
		return "", err
	}
	if !api.NewerVersion(m.Version, Build.Version) {
		return "", fmt.Errorf("already up to date (%s; latest is %s)", Build.Version, m.Version)
	}
	f, ok := m.Files["linux-"+runtime.GOARCH]
	if !ok || f.Size <= 0 || len(f.SHA256) != 64 || strings.ContainsAny(f.Name, "/\\") || f.Name == "" {
		return "", fmt.Errorf("release %s has no valid build for linux-%s", m.Version, runtime.GOARCH)
	}
	fmt.Fprintf(w, "Downloading %s %s (%.1f MB)\n", f.Name, m.Version, float64(f.Size)/(1<<20))
	bin, err := fetch(ctx, strings.TrimRight(Build.UpdateURL, "/")+"/"+f.Name, f.Size)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(bin)
	if int64(len(bin)) != f.Size || hex.EncodeToString(sum[:]) != strings.ToLower(f.SHA256) {
		return "", errors.New("downloaded binary doesn't match the signed manifest: refusing to install")
	}
	tmp := BinPath + ".new"
	if err := os.WriteFile(tmp, bin, 0o755); err != nil {
		return "", err
	}
	out, err := exec.Command(tmp, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != m.Version {
		os.Remove(tmp)
		return "", fmt.Errorf("new binary reports version %q, expected %s", strings.TrimSpace(string(out)), m.Version)
	}
	if err := os.Rename(tmp, BinPath); err != nil {
		return "", err
	}
	fmt.Fprintf(w, "Installed %s. The panel restarts in a moment.\n", m.Version)
	return m.Version, nil
}

func (s *Server) update(w http.ResponseWriter, r *http.Request) {
	defer s.lockSite("update")()
	o := &oplog{Writer: newStream(w)}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	v, err := SelfUpdate(ctx, o)
	if err != nil {
		o.fail("%v", err)
		return
	}
	o.ok(v)
	// Restart ourselves last, after the reply went out.
	go func() {
		time.Sleep(time.Second)
		RestartPanel()
	}()
}

// RestartPanel restarts both services; root goes last and without waiting,
// since it may be the caller.
func RestartPanel() {
	run("systemctl", "restart", "gripen-web")
	run("systemctl", "--no-block", "restart", "gripen-root")
}
