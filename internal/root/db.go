package root

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gripen/internal/api"
)

// Databases are created by root with one user per database (same name)
// and a random password. The panel browses them as that user, never as a
// database superuser.

type dbRecord struct {
	Engine   string    `json:"engine"`
	Name     string    `json:"name"`
	Site     string    `json:"site,omitempty"`
	Password string    `json:"password"`
	Created  time.Time `json:"created"`
}

func dbKey(engine, name string) string { return engine + "/" + name }

// Small-server tuning: both engines default to settings for much bigger machines.
const mariadbConf = `# Managed by gripen: tuned for a small VPS.
[mysqld]
bind-address = 127.0.0.1
skip-name-resolve
performance_schema = OFF
innodb_buffer_pool_size = 64M
innodb_log_buffer_size = 8M
key_buffer_size = 8M
max_connections = 40
tmp_table_size = 16M
max_heap_table_size = 16M
`

const postgresConf = `# Managed by gripen: tuned for a small VPS.
listen_addresses = 'localhost'
max_connections = 40
shared_buffers = 64MB
work_mem = 4MB
maintenance_work_mem = 32MB
effective_cache_size = 256MB
`

func aptInstall(w io.Writer, pkgs ...string) error {
	cmd := exec.Command("apt-get", append([]string{"install", "-y", "-q", "--no-install-recommends"}, pkgs...)...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("apt-get install %s: %w", strings.Join(pkgs, " "), err)
	}
	return nil
}

func engineStatus(engine string) string {
	bin, unit := "mariadb", "mariadb"
	if engine == api.EnginePostgres {
		bin, unit = "psql", "postgresql"
	}
	if _, err := exec.LookPath(bin); err != nil {
		return ""
	}
	if exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil {
		return "running"
	}
	return "installed"
}

func (s *Server) dbInstall(w http.ResponseWriter, r *http.Request) {
	engine := r.PathValue("engine")
	if !api.ValidEngine(engine) && engine != "sqlite" {
		reply(w, nil, errors.New("unknown engine"))
		return
	}
	defer s.lockSite("db:install")()
	o := &oplog{Writer: newStream(w)}
	var err error
	switch engine {
	case "sqlite":
		err = aptInstall(o, "sqlite3")
	case api.EngineMariaDB:
		if err = aptInstall(o, "mariadb-server", "mariadb-client"); err == nil {
			if err = writeAtomic("/etc/mysql/mariadb.conf.d/90-gripen.cnf", []byte(mariadbConf), 0o644); err == nil {
				err = run("systemctl", "disable", "--now", "mariadb") // off until started from the panel
			}
		}
	case api.EnginePostgres:
		if err = aptInstall(o, "postgresql"); err == nil {
			dirs, _ := filepath.Glob("/etc/postgresql/*/main/conf.d")
			for _, d := range dirs {
				if err = writeAtomic(filepath.Join(d, "90-gripen.conf"), []byte(postgresConf), 0o644); err != nil {
					break
				}
			}
			if err == nil {
				err = run("systemctl", "disable", "--now", "postgresql") // off until started from the panel
			}
		}
	}
	if err != nil {
		o.fail("%v", err)
		return
	}
	fmt.Fprintf(o, "%s is installed.\n", engine)
	o.ok(engine)
}

// dbEngine starts (and enables at boot) or stops (and disables) an engine.
// Engines are off after install, so they only use memory when wanted.
func (s *Server) dbEngine(w http.ResponseWriter, r *http.Request) {
	engine, action := r.PathValue("engine"), r.PathValue("action")
	if !api.ValidEngine(engine) || engineStatus(engine) == "" {
		reply(w, nil, errors.New("that engine isn't installed"))
		return
	}
	verb := map[string]string{"start": "enable", "stop": "disable"}[action]
	if verb == "" {
		reply(w, nil, errors.New("action must be start or stop"))
		return
	}
	defer s.lockSite("db:install")()
	reply(w, nil, run("systemctl", verb, "--now", engine))
}

// mariaSQL runs SQL as the MariaDB root account over the unix socket
// (socket authentication: only the OS root user gets in this way).
func mariaSQL(sql string) ([]byte, error) {
	cmd := exec.Command("mariadb", "--protocol=socket", "-N", "-B", "-e", sql)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("mariadb: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// pgSQL runs each statement separately as the postgres superuser.
func pgSQL(stmts ...string) ([]byte, error) {
	args := []string{"-u", "postgres", "--", "psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1"}
	for _, s := range stmts {
		args = append(args, "-c", s)
	}
	cmd := exec.Command("runuser", args...)
	cmd.Dir = "/"
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("postgres: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func dbSizes(engine string) map[string]int64 {
	out := map[string]int64{}
	var b []byte
	if engine == api.EngineMariaDB {
		b, _ = mariaSQL("SELECT table_schema, SUM(data_length+index_length) FROM information_schema.tables GROUP BY table_schema")
	} else {
		b, _ = pgSQL("SELECT datname || '\t' || pg_database_size(datname) FROM pg_database")
	}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "\t"); ok {
			out[k], _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		}
	}
	return out
}

func (s *Server) dbStatus(w http.ResponseWriter, r *http.Request) {
	st := api.DBStatus{Engines: map[string]string{}, Databases: []api.Database{}}
	for _, e := range []string{api.EngineMariaDB, api.EnginePostgres} {
		st.Engines[e] = engineStatus(e)
	}
	_, err := exec.LookPath("sqlite3")
	st.SQLite = err == nil
	sizes := map[string]map[string]int64{}
	s.mu.Lock()
	recs := make([]dbRecord, 0, len(s.dbs))
	for _, d := range s.dbs {
		recs = append(recs, *d)
	}
	s.mu.Unlock()
	for _, d := range recs {
		if sizes[d.Engine] == nil && st.Engines[d.Engine] == "running" {
			sizes[d.Engine] = dbSizes(d.Engine)
		}
		st.Databases = append(st.Databases, api.Database{Engine: d.Engine, Name: d.Name, Site: d.Site, Size: sizes[d.Engine][d.Name]})
	}
	reply(w, st, nil)
}

func dbURL(d *dbRecord) string {
	if d.Engine == api.EngineMariaDB {
		return fmt.Sprintf("mysql://%s:%s@127.0.0.1:3306/%s", d.Name, d.Password, d.Name)
	}
	return fmt.Sprintf("postgresql://%s:%s@127.0.0.1:5432/%s", d.Name, d.Password, d.Name)
}

func (s *Server) dbCreate(w http.ResponseWriter, r *http.Request) {
	var in api.Database
	if err := decode(r, &in); err != nil {
		reply(w, nil, err)
		return
	}
	if !api.ValidEngine(in.Engine) || !api.ValidDBName(in.Name) {
		reply(w, nil, errors.New("name: lowercase letters, digits and _, starting with a letter, up to 31 characters"))
		return
	}
	if in.Name == "mysql" || in.Name == "postgres" || strings.HasPrefix(in.Name, "pg_") || in.Name == "root" || in.Name == "sys" || in.Name == "template0" || in.Name == "template1" {
		reply(w, nil, errors.New("that name is reserved"))
		return
	}
	if engineStatus(in.Engine) != "running" {
		reply(w, nil, fmt.Errorf("%s isn't running; start it on the Databases page first", in.Engine))
		return
	}
	defer s.lockSite("db:" + in.Engine)()
	s.mu.Lock()
	_, exists := s.dbs[dbKey(in.Engine, in.Name)]
	_, siteOK := s.sites[in.Site]
	s.mu.Unlock()
	if exists {
		reply(w, nil, errors.New("that database already exists"))
		return
	}
	if in.Site != "" && !siteOK {
		reply(w, nil, errNotFound)
		return
	}
	pw := make([]byte, 24)
	rand.Read(pw)
	d := &dbRecord{Engine: in.Engine, Name: in.Name, Site: in.Site, Password: hex.EncodeToString(pw), Created: time.Now().UTC()}
	var err error
	n, p := d.Name, d.Password // validated name, hex password: safe to interpolate
	if d.Engine == api.EngineMariaDB {
		_, err = mariaSQL(fmt.Sprintf("CREATE DATABASE `%[1]s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; "+
			"CREATE USER '%[1]s'@'localhost' IDENTIFIED BY '%[2]s'; CREATE USER '%[1]s'@'127.0.0.1' IDENTIFIED BY '%[2]s'; "+
			"GRANT ALL PRIVILEGES ON `%[1]s`.* TO '%[1]s'@'localhost'; GRANT ALL PRIVILEGES ON `%[1]s`.* TO '%[1]s'@'127.0.0.1';", n, p))
	} else {
		_, err = pgSQL(fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", n, p), fmt.Sprintf("CREATE DATABASE %[1]s OWNER %[1]s", n),
			fmt.Sprintf("REVOKE CONNECT ON DATABASE %s FROM PUBLIC", n))
	}
	if err != nil {
		reply(w, nil, err)
		return
	}
	s.mu.Lock()
	s.dbs[dbKey(d.Engine, d.Name)] = d
	msg := ""
	if st := s.sites[d.Site]; st != nil && st.HasService() {
		env := s.env[d.Site]
		if env == nil {
			env = map[string]string{}
			s.env[d.Site] = env
		}
		if _, taken := env["DATABASE_URL"]; !taken {
			env["DATABASE_URL"] = dbURL(d)
			if writeAtomic(envFile(st), envFileContent(env), 0o600) == nil {
				msg = "DATABASE_URL was added to " + d.Site + "'s environment."
				s.restartLater(d.Site)
			}
		} else {
			msg = d.Site + " already has a DATABASE_URL; it was left alone."
		}
	}
	err = s.save()
	s.mu.Unlock()
	reply(w, map[string]string{"note": msg}, err)
}

func (s *Server) dbRecord(r *http.Request) (*dbRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.dbs[dbKey(r.PathValue("engine"), r.PathValue("name"))]
	if !ok {
		return nil, errors.New("no such database")
	}
	c := *d
	return &c, nil
}

// dbCreds hands web the database's own credentials for the browser.
func (s *Server) dbCreds(w http.ResponseWriter, r *http.Request) {
	d, err := s.dbRecord(r)
	if err != nil {
		reply(w, nil, err)
		return
	}
	reply(w, api.Database{Engine: d.Engine, Name: d.Name, Site: d.Site, Password: d.Password}, nil)
}

func (s *Server) dbDrop(w http.ResponseWriter, r *http.Request) {
	d, err := s.dbRecord(r)
	if err != nil {
		reply(w, nil, err)
		return
	}
	defer s.lockSite("db:" + d.Engine)()
	n := d.Name
	if d.Engine == api.EngineMariaDB {
		_, err = mariaSQL(fmt.Sprintf("DROP DATABASE IF EXISTS `%[1]s`; DROP USER IF EXISTS '%[1]s'@'localhost'; DROP USER IF EXISTS '%[1]s'@'127.0.0.1';", n))
	} else {
		_, err = pgSQL(fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", n), fmt.Sprintf("DROP ROLE IF EXISTS %s", n))
	}
	if err != nil {
		reply(w, nil, err)
		return
	}
	s.mu.Lock()
	delete(s.dbs, dbKey(d.Engine, d.Name))
	if env := s.env[d.Site]; env != nil && env["DATABASE_URL"] == dbURL(d) {
		delete(env, "DATABASE_URL")
		if st := s.sites[d.Site]; st != nil {
			writeAtomic(envFile(st), envFileContent(env), 0o600)
		}
	}
	err = s.save()
	s.mu.Unlock()
	reply(w, map[string]bool{"ok": true}, err)
}

// --- SQLite, always as the site user ---

func (s *Server) sqliteFiles(w http.ResponseWriter, r *http.Request) {
	st, err := s.site(r.PathValue("name"))
	if err != nil {
		reply(w, nil, err)
		return
	}
	base := siteDir(st.Name)
	var out []string
	for _, top := range []string{"shared", "current", "home"} {
		dir := filepath.Join(base, top)
		if top == "current" {
			if l := readlink(base, "current"); l != "" {
				dir = filepath.Join(base, l)
			}
		}
		// WalkDir uses lstat: symlinks in the site's tree are never followed.
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || len(out) >= 50 {
				return filepath.SkipDir
			}
			rel, _ := filepath.Rel(dir, p)
			if d.IsDir() {
				if strings.Count(rel, "/") >= 3 || d.Name() == "node_modules" || d.Name() == ".venv" || d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			switch filepath.Ext(p) {
			case ".db", ".sqlite", ".sqlite3":
				if d.Type().IsRegular() {
					out = append(out, top+"/"+rel)
				}
			}
			return nil
		})
	}
	reply(w, out, nil)
}

func (s *Server) sqliteRun(ctx context.Context, name string, w io.Writer, args ...string) error {
	st, err := s.site(name)
	if err != nil {
		return err
	}
	u, err := lookupUser(st.User())
	if err != nil {
		return err
	}
	// -safe disables .shell/.system, extensions and ATTACH of other files.
	return runAs(ctx, u, siteDir(name), []string{"PATH=/usr/bin:/bin", "HOME=" + filepath.Join(siteDir(name), "home")}, w, nil,
		"sqlite3", append([]string{"-safe", "-bail", "-cmd", ".timeout 5000"}, args...)...)
}

const maxQueryOut = 8 << 20

type capWriter struct {
	buf  bytes.Buffer
	over bool
}

func (c *capWriter) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > maxQueryOut {
		c.over = true
		return 0, errors.New("result too large")
	}
	return c.buf.Write(p)
}

func (s *Server) sqliteQuery(w http.ResponseWriter, r *http.Request) {
	var q api.SQLiteQuery
	if err := decode(r, &q); err != nil {
		reply(w, nil, err)
		return
	}
	sql := strings.TrimSpace(q.SQL)
	if !api.ValidSQLitePath(q.Path) || sql == "" || len(sql) > 64<<10 || strings.HasPrefix(sql, ".") {
		reply(w, nil, errors.New("bad path or query (dot-commands aren't allowed)"))
		return
	}
	args := []string{"-json"}
	if !q.Write {
		args = append(args, "-readonly")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var out capWriter
	err := s.sqliteRun(ctx, r.PathValue("name"), &out, append(args, filepath.Join(siteDir(r.PathValue("name")), q.Path), " "+sql)...) // leading space: never parsed as an option or dot-command
	if out.over {
		reply(w, nil, errors.New("result is larger than 8 MB; add a LIMIT"))
		return
	}
	if err != nil {
		reply(w, nil, fmt.Errorf("%v: %s", err, strings.TrimSpace(out.buf.String())))
		return
	}
	res, err := parseSQLiteJSON(out.buf.Bytes())
	reply(w, res, err)
}

// parseSQLiteJSON reads sqlite3 -json output keeping column order, which a
// map would lose. Several result sets can follow each other; the last wins.
func parseSQLiteJSON(b []byte) (api.QueryResult, error) {
	res := api.QueryResult{Columns: []string{}, Rows: [][]*string{}}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	for {
		t, err := dec.Token()
		if err == io.EOF {
			return res, nil
		}
		if err != nil {
			return res, fmt.Errorf("reading sqlite output: %w", err)
		}
		if t == json.Delim('[') {
			res = api.QueryResult{Columns: []string{}, Rows: [][]*string{}}
			continue
		}
		if t != json.Delim('{') {
			continue
		}
		var row []*string
		first := len(res.Rows) == 0
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return res, err
			}
			var v any
			if err := dec.Decode(&v); err != nil {
				return res, err
			}
			if first {
				res.Columns = append(res.Columns, fmt.Sprint(kt))
			}
			if v == nil {
				row = append(row, nil)
			} else {
				s := fmt.Sprint(v)
				row = append(row, &s)
			}
		}
		dec.Token() // }
		if len(res.Rows) < 500 {
			res.Rows = append(res.Rows, row)
		} else {
			res.Truncated = true
		}
	}
}

func (s *Server) sqliteDump(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("path")
	if !api.ValidSQLitePath(p) {
		reply(w, nil, errors.New("bad path"))
		return
	}
	if _, err := s.site(r.PathValue("name")); err != nil {
		reply(w, nil, err)
		return
	}
	w.Header().Set("Content-Type", "application/sql")
	s.sqliteRun(r.Context(), r.PathValue("name"), w, "-readonly", filepath.Join(siteDir(r.PathValue("name")), p), ".dump")
}
