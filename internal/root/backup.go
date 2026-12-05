package root

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"gripen/internal/api"
)

// A backup is a .tar.gz:
//
//	manifest.json        site, time, live release
//	site.json, env.json  settings and environment
//	release/...          the live release
//	shared/...           persistent files
//	db/ENGINE-NAME.sql   dumps of databases attached to the site
//
// The file tree is read by `gripen _backup` running as the site user, so a
// symlink planted in the site can't make root copy /etc/shadow into it.
// Encryption happens in gripen-web before anything leaves the server.

type backupManifest struct {
	Format  int       `json:"format"`
	Site    string    `json:"site"`
	Created time.Time `json:"created"`
	Release string    `json:"release"`
}

func (s *Server) backup(w http.ResponseWriter, r *http.Request) {
	st, err := s.site(r.PathValue("name"))
	if err != nil {
		reply(w, nil, err)
		return
	}
	u, err := lookupUser(st.User())
	if err != nil {
		reply(w, nil, err)
		return
	}
	_, cur := releases(&st)
	s.mu.Lock()
	env := s.env[st.Name]
	var dbs []dbRecord
	for _, d := range s.dbs {
		if d.Site == st.Name {
			dbs = append(dbs, *d)
		}
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Trailer", "X-Backup-Error")
	gz, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	tw := tar.NewWriter(gz)
	put := func(name string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: time.Now(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	j := func(v any) []byte { b, _ := json.MarshalIndent(v, "", "  "); return b }
	st.Events, st.Notes = nil, nil
	err = errors.Join(
		put("manifest.json", j(backupManifest{1, st.Name, time.Now().UTC(), cur})),
		put("site.json", j(st)),
		put("env.json", j(env)))

	// Files, as the site user. Its tar stream is re-read entry by entry.
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Hour)
	defer cancel()
	if err == nil {
		err = s.copyChildTar(ctx, u, siteDir(st.Name), tw)
	}
	for _, d := range dbs {
		if err != nil {
			break
		}
		err = dumpDB(ctx, &d, tw)
	}
	err = errors.Join(err, tw.Close(), gz.Close())
	if err != nil {
		// Too late for a status code: report it in the trailer.
		w.Header().Set("X-Backup-Error", strings.ReplaceAll(err.Error(), "\n", " "))
	}
}

// copyChildTar runs `gripen _backup` as the site user and copies its tar
// entries (release/..., shared/...) into tw.
func (s *Server) copyChildTar(ctx context.Context, u sysUser, base string, tw *tar.Writer) error {
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "_backup", base)
	cmd.Dir, cmd.Env = base, []string{"PATH=/usr/bin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(u.uid), Gid: uint32(u.gid), Groups: []uint32{}},
		Setsid:     true, Pdeathsig: syscall.SIGKILL,
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	tr := tar.NewReader(out)
	var copyErr error
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			copyErr = err
			break
		}
		if !strings.HasPrefix(h.Name, "release/") && !strings.HasPrefix(h.Name, "shared/") {
			copyErr = fmt.Errorf("unexpected entry %q from backup reader", h.Name)
			break
		}
		if copyErr = tw.WriteHeader(h); copyErr != nil {
			break
		}
		if _, copyErr = io.Copy(tw, tr); copyErr != nil {
			break
		}
	}
	if copyErr != nil {
		cmd.Process.Kill()
	}
	if err := cmd.Wait(); err != nil && copyErr == nil {
		copyErr = fmt.Errorf("reading site files: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return copyErr
}

func dumpDB(ctx context.Context, d *dbRecord, tw *tar.Writer) error {
	var cmd *exec.Cmd
	if d.Engine == api.EngineMariaDB {
		cmd = exec.CommandContext(ctx, "mariadb-dump", "--protocol=socket", "--single-transaction", "--routines", "--triggers", "--databases", d.Name)
	} else {
		cmd = exec.CommandContext(ctx, "runuser", "-u", "postgres", "--", "pg_dump", "--clean", "--if-exists", "--no-owner", "--no-privileges", d.Name)
		cmd.Dir = "/"
	}
	// Spool: a tar header needs the size up front.
	tmp, err := os.CreateTemp(filepath.Join(StateDir, "tmp"), "dump-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = tmp, &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("dumping %s: %v: %s", d.Name, err, strings.TrimSpace(stderr.String()))
	}
	fi, _ := tmp.Stat()
	tmp.Seek(0, io.SeekStart)
	if err := tw.WriteHeader(&tar.Header{Name: "db/" + d.Engine + "-" + d.Name + ".sql", Mode: 0o600, Size: fi.Size(), ModTime: time.Now(), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err = io.Copy(tw, tmp)
	return err
}

// BackupTar is the body of `gripen _backup BASE`, run as the site user: it
// writes base/current (resolved) and base/shared as an uncompressed tar to
// stdout. Only what the site user can read ends up in it.
func BackupTar(base string) error {
	if !strings.HasPrefix(base, SitesDir+"/") {
		return errors.New("bad base")
	}
	tw := tar.NewWriter(os.Stdout)
	rel, err := filepath.EvalSymlinks(filepath.Join(base, "current"))
	trees := [][2]string{{"shared", filepath.Join(base, "shared")}}
	if err == nil {
		trees = append([][2]string{{"release", rel}}, trees...)
	}
	for _, t := range trees {
		err := filepath.WalkDir(t[1], func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable: skip
			}
			r, _ := filepath.Rel(t[1], p)
			name := t[0] + "/" + filepath.ToSlash(r)
			if r == "." {
				name = t[0] + "/"
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			switch {
			case d.IsDir():
				if r != "." && d.Name() == "node_modules" && t[0] == "release" {
					return filepath.SkipDir // reinstalled by the install command
				}
				if !strings.HasSuffix(name, "/") {
					name += "/"
				}
				return tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Typeflag: tar.TypeDir, ModTime: info.ModTime()})
			case d.Type()&fs.ModeSymlink != 0:
				link, err := os.Readlink(p)
				if err != nil {
					return nil
				}
				return tw.WriteHeader(&tar.Header{Name: name, Linkname: link, Typeflag: tar.TypeSymlink, ModTime: info.ModTime()})
			case d.Type().IsRegular():
				// O_NONBLOCK: a file swapped for a FIFO mid-walk can't hang us.
				f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
				if err != nil {
					return nil
				}
				defer f.Close()
				fi, err := f.Stat()
				if err != nil || !fi.Mode().IsRegular() {
					return nil
				}
				if err := tw.WriteHeader(&tar.Header{Name: name, Mode: int64(fi.Mode().Perm()), Size: fi.Size(), Typeflag: tar.TypeReg, ModTime: fi.ModTime()}); err != nil {
					return err
				}
				// A file that changes size while we read is padded or cut to the header size.
				n, err := io.Copy(tw, io.LimitReader(f, fi.Size()))
				if err == nil && n < fi.Size() {
					_, err = io.CopyN(tw, zeroReader{}, fi.Size()-n)
				}
				return err
			}
			return nil // sockets, devices
		})
		if err != nil {
			return err
		}
	}
	return tw.Close()
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// --- restore ---

// RestoreFD is the body of `gripen _restore RELEASE SHARED`, run as the site
// user with the backup on fd 3: release/* goes to the new release dir,
// shared/* to the (empty) shared staging dir. Everything else is root's.
func RestoreFD(relDest, sharedDest string) error {
	f := os.NewFile(3, "backup")
	if f == nil {
		return errors.New("no backup on fd 3")
	}
	if !strings.HasPrefix(relDest, SitesDir+"/") || !strings.HasPrefix(sharedDest, SitesDir+"/") {
		return errors.New("bad destination")
	}
	if err := os.Mkdir(relDest, 0o755); err != nil {
		return err
	}
	rr, err := os.OpenRoot(relDest)
	if err != nil {
		return err
	}
	sr, err := os.OpenRoot(sharedDest)
	if err != nil {
		return err
	}
	rel := &extractor{root: rr, left: maxExtracted}
	sh := &extractor{root: sr, left: maxExtracted}
	return walkTar(f, func(h *tar.Header, r io.Reader) error {
		n := cleanName(h.Name)
		if !filepath.IsLocal(n) {
			return fmt.Errorf("unsafe path in backup: %q", n)
		}
		x, rest := rel, ""
		switch {
		case strings.HasPrefix(n, "release/"):
			rest = strings.TrimPrefix(n, "release/")
		case strings.HasPrefix(n, "shared/"):
			x, rest = sh, strings.TrimPrefix(n, "shared/")
		default:
			return nil
		}
		switch h.Typeflag {
		case tar.TypeDir:
			return x.put(rest, kDir, 0, "", nil)
		case tar.TypeReg:
			return x.put(rest, kFile, fs.FileMode(h.Mode), "", r)
		case tar.TypeSymlink:
			return x.put(rest, kLink, 0, h.Linkname, nil)
		}
		return nil
	})
}

// restore takes a plain .tar.gz backup. The release is staged (or made
// live with ?live=1), shared files and env are replaced, and with ?db=1
// database dumps are imported into the site's databases of the same name.
func (s *Server) restore(w http.ResponseWriter, r *http.Request) {
	st, err := s.site(r.PathValue("name"))
	if err != nil {
		reply(w, nil, err)
		return
	}
	u, err := lookupUser(st.User())
	if err != nil {
		reply(w, nil, err)
		return
	}
	tmp, err := os.CreateTemp(filepath.Join(StateDir, "tmp"), "restore-*")
	if err != nil {
		reply(w, nil, err)
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := io.Copy(tmp, http.MaxBytesReader(w, r.Body, 8<<30)); err != nil {
		reply(w, nil, fmt.Errorf("upload failed: %w", err))
		return
	}
	// Root reads only the small JSON parts and the SQL dumps; files are
	// written by the site user.
	var man backupManifest
	var env map[string]string
	var dumps []string
	err = walkTar(tmp, func(h *tar.Header, rd io.Reader) error {
		switch n := cleanName(h.Name); {
		case n == "manifest.json":
			return json.NewDecoder(io.LimitReader(rd, 1<<20)).Decode(&man)
		case n == "env.json":
			return json.NewDecoder(io.LimitReader(rd, 1<<20)).Decode(&env)
		case strings.HasPrefix(n, "db/") && strings.HasSuffix(n, ".sql"):
			dumps = append(dumps, n)
		}
		return nil
	})
	if err == nil && man.Format != 1 {
		err = errors.New("not a gripen backup")
	}
	if err == nil && env != nil {
		err = api.ValidateEnv(env)
	}
	if err != nil {
		reply(w, nil, err)
		return
	}
	defer s.lockSite(st.Name)()
	o := &oplog{Writer: newStream(w)}
	id, dest, err := newReleaseDir(st.Name)
	if err != nil {
		o.fail("%v", err)
		return
	}
	base := siteDir(st.Name)
	stage := filepath.Join(base, ".restore-shared")
	os.RemoveAll(stage)
	if err := os.Mkdir(stage, 0o750); err != nil {
		o.fail("%v", err)
		return
	}
	os.Chown(stage, u.uid, u.gid)
	fmt.Fprintf(o, "Restoring %s backup from %s into release %s\n", man.Site, man.Created.Format(time.RFC1123), id)
	// The site user gets a read-only descriptor: root reads the dumps from
	// this file again afterwards.
	ro, err := os.Open(tmp.Name())
	if err != nil {
		o.fail("%v", err)
		return
	}
	defer ro.Close()
	ctx := context.WithoutCancel(r.Context())
	if err := runAs(ctx, u, base, []string{"PATH=/usr/bin:/bin"}, o, []*os.File{ro}, "/proc/self/exe", "_restore", dest, stage); err != nil {
		os.RemoveAll(dest)
		os.RemoveAll(stage)
		o.fail("extract failed: %v", err)
		return
	}
	// Swap shared in: base is root-owned, so only root can rename here.
	old := filepath.Join(base, ".shared-old")
	os.RemoveAll(old)
	if err := os.Rename(filepath.Join(base, "shared"), old); err == nil {
		os.Rename(stage, filepath.Join(base, "shared"))
		os.RemoveAll(old)
	}
	if env != nil && st.HasService() {
		s.mu.Lock()
		s.env[st.Name] = env
		writeAtomic(envFile(&st), envFileContent(env), 0o600)
		s.save()
		s.mu.Unlock()
		fmt.Fprintln(o, "Environment restored.")
	}
	if r.URL.Query().Get("db") == "1" {
		for _, n := range dumps {
			if err := s.importDump(ctx, tmp, n, st.Name, o); err != nil {
				fmt.Fprintf(o, "warning: %v\n", err)
			}
		}
	}
	s.setNote(st.Name, id, "restored from backup "+man.Created.Format("2006-01-02 15:04"))
	if r.URL.Query().Get("live") == "1" {
		if err := s.goLive(st.Name, id, o); err != nil {
			o.fail("restored release %s didn't come up: %v", id, err)
			return
		}
		s.event(st.Name, true, "Backup restored; release %s is live", id)
	} else {
		s.event(st.Name, true, "Backup restored; release %s staged", id)
		fmt.Fprintf(o, "Release %s is staged; make it live from the panel.\n", id)
	}
	o.ok(id)
}

// importDump loads db/ENGINE-NAME.sql into the site's database of that name.
func (s *Server) importDump(ctx context.Context, f *os.File, entry, site string, o io.Writer) error {
	engine, name, _ := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(entry, "db/"), ".sql"), "-")
	s.mu.Lock()
	d, ok := s.dbs[dbKey(engine, name)]
	var rec dbRecord
	if ok {
		rec = *d
	}
	s.mu.Unlock()
	if !ok || rec.Site != site {
		return fmt.Errorf("%s: no %s database %q attached to this site; skipped", entry, engine, name)
	}
	pr, pw := io.Pipe()
	go func() {
		pw.CloseWithError(walkTar(f, func(h *tar.Header, rd io.Reader) error {
			if cleanName(h.Name) == entry {
				_, err := io.Copy(pw, rd)
				return err
			}
			return nil
		}))
	}()
	// The dump comes from an uploaded file: import it as the database's own
	// user, with the client unprivileged (see runClient), never as root.
	bin, args, err := clientArgs(&rec, "import", nil)
	if err != nil {
		return err
	}
	var stderr tailWriter
	err = runClient(ctx, &rec, bin, args, pr, io.Discard, &stderr)
	pr.Close()
	if err != nil {
		return fmt.Errorf("importing %s: %v: %s", entry, err, strings.TrimSpace(string(stderr.b)))
	}
	fmt.Fprintf(o, "Imported %s into %s.\n", entry, name)
	return nil
}
