package root

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"gripen/internal/api"
)

const (
	maxUpload    = 1 << 30
	keepReleases = 5
	keepLogs     = 30
	installLimit = 20 * time.Minute
	startTimeout = 60 * time.Second
	drainTime    = 10 * time.Second
	maxEvents    = 30
)

// GitHub's published ed25519 host key, pinned so a deploy key never talks
// to an impostor. Other hosts are trusted on first use.
const githubHostKey = "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

// One build at a time: on a small VPS two npm installs at once is how the
// OOM killer gets involved.
var buildSem = make(chan struct{}, 1)

// --- output ---

// stream is a flushing text writer for long-running operations.
type stream struct {
	mu   sync.Mutex
	w    http.ResponseWriter
	rc   *http.ResponseController
	gone bool
}

func newStream(w http.ResponseWriter) *stream {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	return &stream{w: w, rc: http.NewResponseController(w)}
}

// Write never fails: if the client went away, the pipeline keeps going and
// only the log file gets the rest.
func (s *stream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.gone {
		if _, err := s.w.Write(p); err != nil || s.rc.Flush() != nil {
			s.gone = true
		}
	}
	return len(p), nil
}

// out is what a pipeline writes to: the client stream (if any) and the
// release's log file.
type oplog struct {
	io.Writer
	file *os.File
}

func (s *Server) openLog(w io.Writer, name, id string) *oplog {
	dir := filepath.Join(StateDir, "logs", name)
	os.MkdirAll(dir, 0o700)
	f, err := os.OpenFile(filepath.Join(dir, id+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return &oplog{Writer: w}
	}
	fmt.Fprintf(f, "=== %s\n", time.Now().UTC().Format(time.RFC3339))
	return &oplog{Writer: io.MultiWriter(&logCap{f: f}, w), file: f}
}

// maxLog caps each release log, so a build that prints forever can't fill
// the disk (the client stream still gets everything).
const maxLog = 8 << 20

type logCap struct {
	f *os.File
	n int
}

func (c *logCap) Write(p []byte) (int, error) {
	if left := maxLog - c.n; left > 0 {
		if len(p) <= left {
			c.f.Write(p)
		} else {
			c.f.Write(p[:left])
			c.f.WriteString("\n[log truncated: over 8 MB]\n")
		}
	}
	c.n += len(p)
	return len(p), nil
}

func (o *oplog) Close() {
	if o.file != nil {
		o.file.Close()
	}
}
func (o *oplog) ok(payload string)            { fmt.Fprintf(o, "%s%s\n", api.StreamOK, payload) }
func (o *oplog) fail(format string, a ...any) { fmt.Fprintf(o, api.StreamFail+format+"\n", a...) }

func execOutput(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// runAs runs a command as an unprivileged user in its own process group,
// killed as a group on timeout. extra files become fd 3, 4, ...
func runAs(ctx context.Context, u sysUser, dir string, env []string, w io.Writer, extra []*os.File, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr, cmd.ExtraFiles = dir, env, w, w, extra
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(u.uid), Gid: uint32(u.gid), Groups: []uint32{}},
		Setsid:     true,
		Pdeathsig:  syscall.SIGKILL,
	}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	return cmd.Run()
}

// buildMemMB caps install/build commands at 75% of RAM, so a runaway build
// gets killed instead of the panel or other sites.
func buildMemMB() int {
	b, _ := os.ReadFile("/proc/meminfo")
	var kb int
	fmt.Sscanf(string(b), "MemTotal: %d kB", &kb)
	return max(kb*3/4>>10, 256)
}

type buildSpec struct {
	Env []string `json:"env"`
	Cmd string   `json:"cmd"`
}

// runBuild runs a shell command as the site user inside a transient systemd
// scope with a memory cap and low CPU weight.
//
// systemd-run itself runs as root until it execs the command, so it must not
// see the site's variables (LD_PRELOAD would load a site file into root).
// It gets a fixed environment; the site's travels on stdin to `gripen
// _build`, which applies it only after systemd-run has dropped to the user.
func runBuild(ctx context.Context, u sysUser, dir string, env []string, w io.Writer, command string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	spec, err := json.Marshal(buildSpec{Env: env, Cmd: command})
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "systemd-run", "--scope", "--quiet", "--collect",
		"--uid="+strconv.Itoa(u.uid), "--gid="+strconv.Itoa(u.gid),
		"-p", fmt.Sprintf("MemoryMax=%dM", buildMemMB()), "-p", "MemorySwapMax=0", "-p", "CPUWeight=20",
		"--", self, "_build")
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, w, w
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	cmd.Stdin = bytes.NewReader(spec)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	return cmd.Run()
}

// --- releases on disk ---

// releases lists release IDs newest first and the live one.
func releases(st *api.Site) ([]api.Release, string) {
	base := siteDir(st.Name)
	cur, _ := os.Readlink(filepath.Join(base, "current"))
	cur = filepath.Base(cur)
	if !api.ValidReleaseID(cur) {
		cur = ""
	}
	ents, _ := os.ReadDir(filepath.Join(base, "releases"))
	var out []api.Release
	for _, e := range ents {
		if e.IsDir() && api.ValidReleaseID(e.Name()) {
			out = append(out, api.Release{
				ID: e.Name(), Current: e.Name() == cur, Note: st.Notes[e.Name()],
				Scheduled: st.Schedule != nil && st.Schedule.Release == e.Name(),
			})
		}
	}
	slices.Reverse(out)
	return out, cur
}

func releaseExists(name, id string) bool {
	fi, err := os.Lstat(filepath.Join(siteDir(name), "releases", id))
	return api.ValidReleaseID(id) && err == nil && fi.IsDir()
}

// setLink atomically points base/link at releases/id: symlink to a temp
// name, then rename(2) over the old link. base is root-owned, so the site
// user can't race us here.
func setLink(name, link, id string) error {
	if !releaseExists(name, id) {
		return fmt.Errorf("release %s not found", id)
	}
	base := siteDir(name)
	tmp := filepath.Join(base, "."+link+".tmp")
	os.Remove(tmp)
	if err := os.Symlink(filepath.Join("releases", id), tmp); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(base, link))
}

// sealRelease readies a static release for Caddy, whose file_server follows
// symlinks and can read every certificate key on the server:
//
//   - releases/ becomes root:gs-NAME 1771 (sticky), so the site user can
//     still add releases but can't rename or remove one it no longer owns;
//   - every directory in the release becomes root's and not writable by the
//     site user, so nothing in it can be added, swapped or relinked later;
//   - a symlink that resolves outside the release fails the go-live.
//
// Each directory is taken over before it is read, so a process a build left
// behind can't slip an entry in after the check.
func sealRelease(name, id string) error {
	u, err := lookupUser("gs-" + name)
	if err != nil {
		return err
	}
	// base is root's, so releases/ itself can't be swapped for a link.
	return sealIn(filepath.Join(siteDir(name), "releases"), id, u.gid)
}

func sealIn(rels, id string, gid int) error {
	if err := os.Lchown(rels, 0, gid); err != nil {
		return err
	}
	if err := os.Chmod(rels, os.ModeSticky|0o771); err != nil {
		return err
	}
	r, err := os.OpenRoot(filepath.Join(rels, id))
	if err != nil {
		return err
	}
	defer r.Close()
	err = fs.WalkDir(r.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			fi, err := r.Lstat(p)
			if err != nil {
				return err
			}
			if err := r.Lchown(p, 0, 0); err != nil {
				return err
			}
			return r.Chmod(p, fi.Mode().Perm()&^0o022)
		case d.Type()&fs.ModeSymlink != 0:
			// os.Root resolves the link and refuses to leave the release.
			if _, err := r.Stat(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("symlink %s leads outside the release", p)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Until "." was root's, the site user could have renamed it away: the
	// release must still be the directory that was sealed.
	sealed, err1 := r.Stat(".")
	here, err2 := os.Lstat(filepath.Join(rels, id))
	if err1 != nil || err2 != nil || !os.SameFile(sealed, here) {
		return errors.New("release changed while it was being prepared; deploy again")
	}
	return nil
}

func newReleaseDir(name string) (string, string, error) {
	// IDs have one-second resolution; the caller holds the site lock, so
	// waiting out the second is enough to make back-to-back deploys unique.
	for range 3 {
		id := time.Now().UTC().Format("20060102-150405")
		dest := filepath.Join(siteDir(name), "releases", id)
		if _, err := os.Lstat(dest); err != nil {
			return id, dest, nil
		}
		time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
	}
	return "", "", errors.New("release directory clash; try again")
}

// prune keeps the newest releases plus the live, other-slot and scheduled
// ones, and the newest logs.
func (s *Server) prune(name string) {
	st, err := s.site(name)
	if err != nil {
		return
	}
	rels, cur := releases(&st)
	keep := []string{cur}
	if st.Schedule != nil {
		keep = append(keep, st.Schedule.Release)
	}
	for _, slot := range []string{"a", "b"} {
		if l, err := os.Readlink(filepath.Join(siteDir(name), "slot-"+slot)); err == nil {
			keep = append(keep, filepath.Base(l))
		}
	}
	s.mu.Lock()
	for i, rel := range rels {
		if i >= keepReleases && !slices.Contains(keep, rel.ID) {
			os.RemoveAll(filepath.Join(siteDir(name), "releases", rel.ID))
			if live := s.sites[name]; live != nil {
				delete(live.Notes, rel.ID)
			}
		}
	}
	s.save()
	s.mu.Unlock()
	logs, _ := os.ReadDir(filepath.Join(StateDir, "logs", name))
	for i := 0; i < len(logs)-keepLogs; i++ {
		os.Remove(filepath.Join(StateDir, "logs", name, logs[i].Name()))
	}
}

// --- events & notes ---

func (s *Server) event(name string, ok bool, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	log.Printf("site %s: %s", name, msg)
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.sites[name]
	if st == nil {
		return
	}
	ev := api.Event{At: time.Now().UTC(), OK: ok, Msg: msg}
	st.Events = append(st.Events, ev)
	s.seq++
	s.feed = append(s.feed, api.FeedEvent{Seq: s.seq, Site: name, Event: ev})
	if len(s.feed) > 200 {
		s.feed = s.feed[len(s.feed)-200:]
	}
	if len(st.Events) > maxEvents {
		st.Events = st.Events[len(st.Events)-maxEvents:]
	}
	s.save()
}

func (s *Server) setNote(name, id, note string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.sites[name]; st != nil {
		if st.Notes == nil {
			st.Notes = map[string]string{}
		}
		st.Notes[id] = note
		s.save()
	}
}

func cleanNote(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > 140 {
		s = s[:140]
	}
	return s
}

// --- health & go-live ---

func nRestarts(unit string) string {
	b, _ := exec.Command("systemctl", "show", "-p", "NRestarts", "--value", unit).Output()
	return strings.TrimSpace(string(b))
}

var healthClient = &http.Client{
	Timeout:       3 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// waitHealthy waits until the slot accepts connections (and answers the
// health path below 400, if set). It gives up early if systemd had to
// auto-restart the unit, i.e. the new release crashed.
func waitHealthy(st *api.Site, slot string) error {
	unit, port := unitFor(st, slot), slotPort(st, slot)
	deadline := time.Now().Add(startTimeout)
	n0 := nRestarts(unit)
	var last string
	for time.Now().Before(deadline) {
		if unitStatus([]string{unit})[0] == "failed" || nRestarts(unit) != n0 {
			return errors.New("app exited right after starting")
		}
		addr := "127.0.0.1:" + strconv.Itoa(port)
		if st.HealthPath == "" {
			if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
				c.Close()
				return nil
			}
		} else {
			req, _ := http.NewRequest("GET", "http://"+addr+st.HealthPath, nil)
			if len(st.Domains) > 0 {
				req.Host = st.Domains[0]
			}
			if resp, err := healthClient.Do(req); err == nil {
				resp.Body.Close()
				if resp.StatusCode < 400 {
					return nil
				}
				last = fmt.Sprintf(" (last answer: %s)", resp.Status)
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	if st.HealthPath != "" {
		return fmt.Errorf("%s on port %d did not answer below 400 within %s%s", st.HealthPath, port, startTimeout, last)
	}
	return fmt.Errorf("app did not listen on 127.0.0.1:$PORT (%d) within %s", port, startTimeout)
}

// goLive makes a release live. Caller holds the site lock.
//
// Node/Python sites alternate between two slots. With zero-downtime on,
// the new slot starts next to the old one, Caddy is reloaded gracefully to
// send new requests to it, and the old slot is stopped after a short drain.
// With it off, the old slot stops first, so only one copy is ever in memory.
// If the new slot isn't healthy nothing switches and the old one keeps (or
// goes back to) serving.
func (s *Server) goLive(name, id string, w io.Writer) error {
	st, err := s.site(name)
	if err != nil {
		return err
	}
	if !releaseExists(name, id) {
		return fmt.Errorf("release %s not found", id)
	}
	if !st.HasService() {
		if st.Type == api.TypeStatic {
			if err := sealRelease(name, id); err != nil {
				return err
			}
		}
		return setLink(name, "current", id)
	}
	old := st.Slot
	next := "a"
	if old != "" {
		next = other(old)
	}
	nu, ou := unitFor(&st, next), unitFor(&st, old)
	if err := setLink(name, "slot-"+next, id); err != nil {
		return err
	}
	if old != "" && !st.ZeroDowntime {
		fmt.Fprintf(w, "Stopping %s (zero-downtime is off)\n", ou)
		run("systemctl", "stop", ou)
	}
	fmt.Fprintf(w, "Starting %s on port %d\n", nu, slotPort(&st, next))
	run("systemctl", "reset-failed", nu)
	err = run("systemctl", "restart", nu)
	if err == nil {
		err = waitHealthy(&st, next)
	}
	if err == nil {
		err = setLink(name, "current", id)
	}
	if err == nil {
		s.mu.Lock()
		if live := s.sites[name]; live != nil {
			live.Slot = next
		}
		if err = applyCaddy(s.list(), s.panel); err != nil {
			s.sites[name].Slot = old
		}
		s.save()
		s.mu.Unlock()
		if err != nil && old != "" {
			setLink(name, "current", filepath.Base(readlink(siteDir(name), "slot-"+old)))
		}
	}
	if err != nil {
		logs, _ := execOutput("journalctl", "-u", nu, "-n", "30", "--no-pager", "-o", "cat")
		fmt.Fprintf(w, "--- last log lines of %s ---\n%s----\n", nu, logs)
		run("systemctl", "stop", nu)
		if old != "" && !st.ZeroDowntime {
			run("systemctl", "reset-failed", ou)
			run("systemctl", "start", ou)
		}
		return err
	}
	run("systemctl", "enable", "--quiet", nu)
	if old != "" {
		run("systemctl", "disable", "--quiet", ou)
		if st.ZeroDowntime {
			fmt.Fprintf(w, "Traffic switched to %s; draining %s for %s\n", nu, ou, drainTime)
			time.Sleep(drainTime)
		}
		run("systemctl", "stop", ou)
	}
	return nil
}

func readlink(base, link string) string {
	l, _ := os.Readlink(filepath.Join(base, link))
	return l
}

// restartSite restarts the app; with zero-downtime on it is a blue-green
// restart of the live release.
func (s *Server) restartSite(name string, w io.Writer) error {
	st, err := s.site(name)
	if err != nil || !st.HasService() {
		return err
	}
	_, cur := releases(&st)
	if cur == "" {
		return nil // nothing deployed yet
	}
	if st.ZeroDowntime {
		return s.goLive(name, cur, w)
	}
	run("systemctl", "reset-failed", liveUnit(&st))
	return run("systemctl", "restart", liveUnit(&st))
}

// --- deploy pipeline ---

// golive says what happens once a release is built.
type golive struct {
	mode string // "live", "stage" or "schedule"
	at   time.Time
}

func parseGoLive(q url.Values) (golive, error) {
	if at := q.Get("at"); at != "" {
		t, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return golive{}, errors.New("at must be an RFC 3339 time, e.g. 2026-12-05T02:00:00+01:00")
		}
		if t.Before(time.Now().Add(-time.Minute)) || t.After(time.Now().AddDate(0, 3, 0)) {
			return golive{}, errors.New("schedule a time between now and 3 months ahead")
		}
		return golive{"schedule", t.UTC()}, nil
	}
	if q.Get("stage") == "1" {
		return golive{mode: "stage"}, nil
	}
	return golive{mode: "live"}, nil
}

func (s *Server) installEnv(st *api.Site, dir string) []string {
	env := []string{"PATH=" + sitePath(st, dir), "HOME=" + filepath.Join(siteDir(st.Name), "home"), "LANG=C.UTF-8", "CI=true"}
	s.mu.Lock()
	for k, v := range s.env[st.Name] {
		env = append(env, k+"="+v)
	}
	s.mu.Unlock()
	return env
}

// finish runs the install/build command in a fresh release and then makes
// it live, stages it, or schedules it. It reports through o and the event log.
func (s *Server) finish(ctx context.Context, st *api.Site, u sysUser, id, dest string, g golive, o *oplog) {
	if st.InstallCmd != "" {
		select {
		case buildSem <- struct{}{}:
		default:
			fmt.Fprintln(o, "Waiting for another build to finish…")
			buildSem <- struct{}{}
		}
		fmt.Fprintf(o, "$ %s   (memory cap %d MB)\n", st.InstallCmd, buildMemMB())
		ictx, cancel := context.WithTimeout(ctx, installLimit)
		err := runBuild(ictx, u, dest, s.installEnv(st, dest), o, st.InstallCmd)
		cancel()
		<-buildSem
		if err != nil {
			os.RemoveAll(dest)
			o.fail("command failed: %v", err)
			s.event(st.Name, false, "Build of %s failed: %v", id, err)
			return
		}
	}
	switch g.mode {
	case "stage":
		s.event(st.Name, true, "Release %s staged", id)
		fmt.Fprintf(o, "Release %s is staged. Make it live from the panel or with gripen rollback %s.\n", id, id)
	case "schedule":
		s.mu.Lock()
		if live := s.sites[st.Name]; live != nil {
			live.Schedule = &api.Schedule{Release: id, At: g.at}
		}
		s.save()
		s.mu.Unlock()
		s.event(st.Name, true, "Release %s scheduled to go live at %s", id, g.at.Format(time.RFC3339))
		fmt.Fprintf(o, "Release %s goes live at %s.\n", id, g.at.Local().Format(time.RFC1123))
	default:
		if err := s.goLive(st.Name, id, o); err != nil {
			_, cur := releases(st)
			os.RemoveAll(dest) // never offer a crashed build as a rollback target
			if cur != "" {
				err = fmt.Errorf("%w; %s is still live", err, cur)
			}
			o.fail("%v", err)
			s.event(st.Name, false, "Deploy of %s failed: %v", id, err)
			return
		}
		fmt.Fprintf(o, "Release %s is live.\n", id)
		s.event(st.Name, true, "Release %s is live", id)
	}
	s.prune(st.Name)
	o.ok(id)
}

// deploy takes an uploaded .tar.gz/.zip. ?stage=1 or ?at=RFC3339 defer go-live.
func (s *Server) deploy(w http.ResponseWriter, r *http.Request) {
	st, err := s.site(r.PathValue("name"))
	if err != nil {
		reply(w, nil, err)
		return
	}
	g, err := parseGoLive(r.URL.Query())
	if err != nil {
		reply(w, nil, err)
		return
	}
	u, err := lookupUser(st.User())
	if err != nil {
		reply(w, nil, err)
		return
	}
	// Spool the whole upload before replying: HTTP/1 can't read the body
	// after the response has started. The temp file lives in root's 0700
	// dir and reaches the extractor only as an inherited fd.
	tmp, err := os.CreateTemp(filepath.Join(StateDir, "tmp"), "upload-*")
	if err != nil {
		reply(w, nil, err)
		return
	}
	defer tmp.Close()
	defer os.Remove(tmp.Name())
	size, err := io.Copy(tmp, http.MaxBytesReader(w, r.Body, maxUpload))
	if err != nil {
		reply(w, nil, fmt.Errorf("upload failed: %w", err))
		return
	}
	defer s.lockSite(st.Name)()
	st, _ = s.site(st.Name) // settings may have changed while we waited
	id, dest, err := newReleaseDir(st.Name)
	if err != nil {
		reply(w, nil, err)
		return
	}
	o := s.openLog(newStream(w), st.Name, id)
	defer o.Close()
	fmt.Fprintf(o, "Received %.1f MB, extracting release %s\n", float64(size)/(1<<20), id)
	// The pipeline outlives the client: closing the browser doesn't half-deploy.
	ctx := context.WithoutCancel(r.Context())
	if _, err := tmp.Seek(0, io.SeekStart); err == nil {
		err = runAs(ctx, u, siteDir(st.Name), []string{"PATH=/usr/bin:/bin"}, o, []*os.File{tmp}, "/proc/self/exe", "_extract", dest)
	}
	if err != nil {
		os.RemoveAll(dest)
		o.fail("extract failed: %v", err)
		return
	}
	s.setNote(st.Name, id, "upload")
	s.finish(ctx, &st, u, id, dest, g, o)
}

// build clones the site's repository at its branch and runs the build.
func (s *Server) build(w http.ResponseWriter, r *http.Request) {
	st, err := s.site(r.PathValue("name"))
	if err == nil && st.Repo == "" {
		err = errors.New("this site has no repository; deploy by upload instead")
	}
	if err != nil {
		reply(w, nil, err)
		return
	}
	g, err := parseGoLive(r.URL.Query())
	if err != nil {
		reply(w, nil, err)
		return
	}
	u, err := lookupUser(st.User())
	if err != nil {
		reply(w, nil, err)
		return
	}
	defer s.lockSite(st.Name)()
	st, _ = s.site(st.Name)
	id, dest, err := newReleaseDir(st.Name)
	if err != nil {
		reply(w, nil, err)
		return
	}
	o := s.openLog(newStream(w), st.Name, id)
	defer o.Close()
	ctx := context.WithoutCancel(r.Context())
	if err := ensureDeployKey(ctx, &st, u); err != nil {
		o.fail("deploy key: %v", err)
		return
	}
	home := filepath.Join(siteDir(st.Name), "home")
	env := []string{
		"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + home, "LANG=C.UTF-8",
		"GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=https:ssh",
		"GIT_SSH_COMMAND=ssh -i " + home + "/.ssh/gripen_deploy -o IdentitiesOnly=yes -o BatchMode=yes" +
			" -o UserKnownHostsFile=" + home + "/.ssh/known_hosts -o StrictHostKeyChecking=accept-new",
	}
	fmt.Fprintf(o, "Cloning %s (%s) into release %s\n", st.Repo, st.Branch, id)
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	err = runAs(cctx, u, filepath.Join(siteDir(st.Name), "releases"), env, o, nil,
		"git", "clone", "--quiet", "--depth", "1", "--single-branch", "--branch", st.Branch, "--", st.Repo, dest)
	cancel()
	if err != nil {
		os.RemoveAll(dest)
		o.fail("git clone failed: %v (private repo? add the site's deploy key on GitHub)", err)
		s.event(st.Name, false, "Clone of %s@%s failed", st.Repo, st.Branch)
		return
	}
	var head bytes.Buffer
	runAs(ctx, u, dest, env, &head, nil, "git", "log", "-1", "--format=%h %s")
	note := cleanNote("git " + head.String())
	fmt.Fprintln(o, note)
	os.RemoveAll(filepath.Join(dest, ".git")) // never serve or ship repository internals
	s.setNote(st.Name, id, note)
	s.finish(ctx, &st, u, id, dest, g, o)
}

// ensureDeployKey creates the site's SSH key and known_hosts, as the site
// user, so root never writes into a directory the site user controls.
func ensureDeployKey(ctx context.Context, st *api.Site, u sysUser) error {
	home := filepath.Join(siteDir(st.Name), "home")
	script := `set -e; umask 077; mkdir -p .ssh
[ -f .ssh/gripen_deploy ] || ssh-keygen -q -t ed25519 -N "" -C "gripen-$SITE" -f .ssh/gripen_deploy
grep -qF "$GH_KEY" .ssh/known_hosts 2>/dev/null || echo "$GH_KEY" >> .ssh/known_hosts`
	var buf bytes.Buffer
	err := runAs(ctx, u, home, []string{"PATH=/usr/bin:/bin", "HOME=" + home, "SITE=" + st.Name, "GH_KEY=" + githubHostKey},
		&buf, nil, "/bin/sh", "-c", script)
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(buf.String()))
	}
	return nil
}

// keyFor creates the deploy key now, so it can be added to the repository
// before the first build. Failure here is retried by the build itself.
func keyFor(st *api.Site) {
	if u, err := lookupUser(st.User()); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := ensureDeployKey(ctx, st, u); err != nil {
			log.Printf("site %s deploy key: %v", st.Name, err)
		}
	}
}

// deployKey reads the public key through os.Root, so a symlink planted in
// the site's home can't make root read some other file.
func deployKey(name string) string {
	r, err := os.OpenRoot(filepath.Join(siteDir(name), "home"))
	if err != nil {
		return ""
	}
	defer r.Close()
	// Non-blocking, and only a regular file: a FIFO here would hang root.
	f, err := r.OpenFile(".ssh/gripen_deploy.pub", os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(f, 512))
	k := strings.TrimSpace(string(b))
	if !strings.HasPrefix(k, "ssh-ed25519 ") || strings.ContainsAny(k, "\n\r") {
		return ""
	}
	return k
}

// rollback makes the given release live (now, or at ?at=), or the one
// before the live release.
func (s *Server) rollback(w http.ResponseWriter, r *http.Request) {
	st, err := s.site(r.PathValue("name"))
	if err != nil {
		reply(w, nil, err)
		return
	}
	var in struct {
		Release string `json:"release"`
	}
	if r.ContentLength != 0 {
		if err := decode(r, &in); err != nil && !errors.Is(err, io.EOF) {
			reply(w, nil, err)
			return
		}
	}
	g, err := parseGoLive(r.URL.Query())
	if err != nil {
		reply(w, nil, err)
		return
	}
	defer s.lockSite(st.Name)()
	rels, cur := releases(&st)
	target := in.Release
	if target == "" {
		for i, rel := range rels {
			if rel.ID == cur && i+1 < len(rels) {
				target = rels[i+1].ID
			}
		}
		if target == "" {
			reply(w, nil, errors.New("no earlier release to roll back to"))
			return
		}
	}
	if !releaseExists(st.Name, target) {
		reply(w, nil, errors.New("no such release"))
		return
	}
	if g.mode == "schedule" {
		s.mu.Lock()
		s.sites[st.Name].Schedule = &api.Schedule{Release: target, At: g.at}
		s.save()
		s.mu.Unlock()
		s.event(st.Name, true, "Release %s scheduled to go live at %s", target, g.at.Format(time.RFC3339))
		reply(w, map[string]string{"scheduled": target}, nil)
		return
	}
	var buf bytes.Buffer
	if err := s.goLive(st.Name, target, &buf); err != nil {
		s.event(st.Name, false, "Switch to %s failed: %v", target, err)
		reply(w, nil, fmt.Errorf("%v\n%s", err, buf.String()))
		return
	}
	s.event(st.Name, true, "Release %s is live (switched from %s)", target, cur)
	reply(w, map[string]string{"current": target}, nil)
}

func (s *Server) cancelSchedule(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.mu.Lock()
	st, ok := s.sites[name]
	var was *api.Schedule
	if ok {
		was, st.Schedule = st.Schedule, nil
		s.save()
	}
	s.mu.Unlock()
	if !ok {
		reply(w, nil, errNotFound)
		return
	}
	if was != nil {
		s.event(name, true, "Scheduled go-live of %s cancelled", was.Release)
	}
	reply(w, map[string]bool{"ok": true}, nil)
}

// scheduler promotes scheduled releases when their time comes.
func (s *Server) scheduler() {
	for range time.Tick(15 * time.Second) {
		now := time.Now()
		var due []string
		s.mu.Lock()
		for n, st := range s.sites {
			if st.Schedule != nil && !st.Schedule.At.After(now) {
				due = append(due, n)
			}
		}
		s.mu.Unlock()
		for _, n := range due {
			go s.runSchedule(n)
		}
	}
}

func (s *Server) runSchedule(name string) {
	defer s.lockSite(name)()
	s.mu.Lock()
	st := s.sites[name]
	if st == nil || st.Schedule == nil || st.Schedule.At.After(time.Now()) {
		s.mu.Unlock()
		return // already handled, cancelled or moved
	}
	id := st.Schedule.Release
	st.Schedule = nil
	s.save()
	s.mu.Unlock()
	o := s.openLog(io.Discard, name, id)
	defer o.Close()
	fmt.Fprintf(o, "Scheduled go-live of %s\n", id)
	if err := s.goLive(name, id, o); err != nil {
		fmt.Fprintf(o, "failed: %v\n", err)
		s.event(name, false, "Scheduled go-live of %s failed: %v", id, err)
		return
	}
	s.event(name, true, "Release %s is live (scheduled)", id)
	s.prune(name)
}

func (s *Server) releaseLog(w http.ResponseWriter, r *http.Request) {
	name, id := r.PathValue("name"), r.PathValue("id")
	if _, err := s.site(name); err != nil || !api.ValidReleaseID(id) {
		reply(w, nil, errNotFound)
		return
	}
	f, err := os.Open(filepath.Join(StateDir, "logs", name, id+".log"))
	if err != nil {
		reply(w, nil, errors.New("no log kept for this release"))
		return
	}
	defer f.Close()
	// Logs from before the cap can be any size: send the last 8 MB.
	if fi, err := f.Stat(); err == nil && fi.Size() > maxLog {
		f.Seek(-maxLog, io.SeekEnd)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	io.Copy(w, f)
}

// BuildExec is the body of `gripen _build`, started by runBuild's systemd-run
// as the site user: it reads the environment and command from stdin, points
// stdin at /dev/null, and becomes /bin/sh -c COMMAND.
func BuildExec() error {
	if os.Geteuid() == 0 {
		return errors.New("_build must not run as root")
	}
	var spec buildSpec
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 4<<20)).Decode(&spec); err != nil {
		return fmt.Errorf("reading build spec: %w", err)
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		return err
	}
	if err := syscall.Dup3(int(null.Fd()), 0, 0); err != nil {
		return err
	}
	return syscall.Exec("/bin/sh", []string{"sh", "-c", spec.Cmd}, spec.Env)
}

// ExtractFD is the body of `gripen _extract DEST`, run as the site user with
// the upload on fd 3.
func ExtractFD(dest string) error {
	f := os.NewFile(3, "upload")
	if f == nil {
		return errors.New("no upload on fd 3")
	}
	if !strings.HasPrefix(dest, SitesDir+"/") {
		return errors.New("bad destination")
	}
	return Extract(f, dest)
}
