package web

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gripen/internal/api"
)

// The browser connects as the database's own user (credentials from root),
// so it can only ever see and change that one database. SQLite files are
// queried by root running sqlite3 as the site user.

type dbTarget struct {
	Engine string // mariadb, postgresql or sqlite
	Name   string // database name, or site name for sqlite
	Path   string // sqlite: file inside the site
	pw     string
}

func (t dbTarget) URL() string {
	u := Base + "/databases/" + t.Engine + "/" + t.Name
	if t.Engine == "sqlite" {
		u += "?path=" + url.QueryEscape(t.Path)
	}
	return u
}

// Link points at a table (and page) in the browser.
func (t dbTarget) Link(table string, page int) string {
	v := url.Values{"table": {table}}
	if t.Engine == "sqlite" {
		v.Set("path", t.Path)
	}
	if page > 0 {
		v.Set("page", strconv.Itoa(page))
	}
	return Base + "/databases/" + t.Engine + "/" + t.Name + "?" + v.Encode()
}

func (t dbTarget) Label() string {
	if t.Engine == "sqlite" {
		return t.Name + ": " + t.Path
	}
	return t.Name
}

func (s *Server) target(w http.ResponseWriter, r *http.Request) (dbTarget, bool) {
	t := dbTarget{Engine: r.PathValue("engine"), Name: r.PathValue("name")}
	switch {
	case t.Engine == "sqlite" && api.ValidName(t.Name):
		t.Path = r.FormValue("path")
		if !api.ValidSQLitePath(t.Path) {
			http.Error(w, "bad path", http.StatusBadRequest)
			return t, false
		}
		return t, true
	case api.ValidEngine(t.Engine) && api.ValidDBName(t.Name):
		var d api.Database
		if err := s.root.Do(r.Context(), actor(r), "GET", "/db/"+t.Engine+"/"+t.Name, nil, &d); err != nil {
			s.back(w, r, "/databases", err.Error())
			return t, false
		}
		t.pw = d.Password
		return t, true
	}
	http.NotFound(w, r)
	return t, false
}

// MariaDB and PostgreSQL are queried with their own command-line clients,
// connecting as the database's user (the same clients export and import
// use), so the panel carries no SQL drivers. MariaDB answers in XML, which
// marks NULL explicitly; psql answers in CSV with a random NULL marker.

var reReturnsRows = regexp.MustCompile(`(?is)^\s*(select|show|describe|desc|explain|with|values|table|pragma|returning)\b|\breturning\b`)

const maxRows = 500

func cliCmd(ctx context.Context, t dbTarget, args ...string) *exec.Cmd {
	name := "psql"
	if t.Engine == api.EngineMariaDB {
		name = "mariadb"
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "MYSQL_PWD=" + t.pw, "PGPASSWORD=" + t.pw, "HOME=/nonexistent", "LANG=C.UTF-8"}
	return cmd
}

func (s *Server) runQuery(ctx context.Context, r *http.Request, t dbTarget, q string, write bool) (api.QueryResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if t.Engine == "sqlite" {
		var res api.QueryResult
		err := s.root.Do(ctx, actor(r), "POST", "/sites/"+t.Name+"/sqlite", api.SQLiteQuery{Path: t.Path, SQL: q, Write: write}, &res)
		return res, err
	}
	rowsQ := reReturnsRows.MatchString(q)
	var cmd *exec.Cmd
	var null string
	if t.Engine == api.EngineMariaDB {
		if !rowsQ {
			// The newline ends a trailing "-- comment" before our statement.
			q = strings.TrimRight(q, "; \t\r\n") + "\n;\nSELECT ROW_COUNT() AS n"
		}
		cmd = cliCmd(ctx, t, "--no-defaults", "-h", "127.0.0.1", "-u", t.Name, "--default-character-set=utf8mb4", "--xml", "--binary-as-hex", t.Name)
	} else {
		b := make([]byte, 12)
		rand.Read(b)
		null = "NULL-" + hex.EncodeToString(b)
		args := []string{"-X", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-U", t.Name, "-d", t.Name, "--csv", "-P", "null=" + null}
		if rowsQ {
			args = append(args, "-q") // no command tag after the rows
		}
		cmd = cliCmd(ctx, t, args...)
	}
	cmd.Stdin = strings.NewReader(q)
	var stderr tailBuffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		return api.QueryResult{}, err
	}
	var res api.QueryResult
	var perr error
	switch {
	case t.Engine == api.EngineMariaDB:
		res, perr = parseMariaXML(out, maxRows)
		if !rowsQ {
			res = api.QueryResult{Affected: affectedRows(res)}
		}
	case rowsQ:
		res, perr = parseCSV(out, null, maxRows)
	default:
		res.Affected = parseTag(out)
	}
	if res.Truncated {
		cmd.Process.Kill()
	}
	io.Copy(io.Discard, out)
	if err := cmd.Wait(); err != nil && !res.Truncated {
		msg := stderr.String()
		if i := strings.LastIndex(msg, "ERROR"); i >= 0 {
			msg = msg[i:] // mariadb echoes the failing statement first
		}
		msg = strings.TrimSpace(reCLIPrefix.ReplaceAllString(msg, ""))
		if msg == "" {
			msg = err.Error()
		}
		return api.QueryResult{}, errors.New(msg)
	}
	return res, perr
}

var reCLIPrefix = regexp.MustCompile(`(?m)^psql:<stdin>:\d+: |^ERROR \d+ \(\w+\) at line \d+: `)

// parseMariaXML reads `mariadb --xml`. With several statements the last
// result set wins.
func parseMariaXML(r io.Reader, max int) (api.QueryResult, error) {
	var res api.QueryResult
	d := xml.NewDecoder(r)
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return res, nil
		}
		if err != nil {
			return res, err
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch el.Name.Local {
		case "resultset":
			res = api.QueryResult{Columns: []string{}}
		case "row":
			if len(res.Rows) == max {
				res.Truncated = true
				return res, nil
			}
			var row struct {
				Fields []struct {
					Name string `xml:"name,attr"`
					Nil  string `xml:"nil,attr"`
					Text string `xml:",chardata"`
				} `xml:"field"`
			}
			if err := d.DecodeElement(&row, &el); err != nil {
				return res, err
			}
			cells := make([]*string, len(row.Fields))
			for i, f := range row.Fields {
				if len(res.Rows) == 0 {
					res.Columns = append(res.Columns, f.Name)
				}
				if f.Nil != "true" {
					cells[i] = &f.Text
				}
			}
			res.Rows = append(res.Rows, cells)
		}
	}
}

func affectedRows(res api.QueryResult) int64 {
	if len(res.Rows) == 1 && len(res.Rows[0]) == 1 && res.Rows[0][0] != nil {
		n, _ := strconv.ParseInt(*res.Rows[0][0], 10, 64)
		return max(n, 0) // ROW_COUNT() is -1 after statements that change nothing
	}
	return 0
}

// parseCSV reads `psql --csv`: a header line, then rows; null marks NULL.
func parseCSV(r io.Reader, null string, max int) (api.QueryResult, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = false
	var res api.QueryResult
	head, err := cr.Read()
	if err == io.EOF {
		return res, nil
	}
	if err != nil {
		return res, err
	}
	res.Columns = head
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			return res, nil
		}
		if err != nil {
			return res, err
		}
		if len(res.Rows) == max {
			res.Truncated = true
			return res, nil
		}
		cells := make([]*string, len(rec))
		for i := range rec {
			if rec[i] != null {
				cells[i] = &rec[i]
			}
		}
		res.Rows = append(res.Rows, cells)
	}
}

// parseTag reads psql's command tags ("UPDATE 3", "INSERT 0 1") and returns
// the last count.
func parseTag(r io.Reader) int64 {
	var n int64
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 {
			if v, err := strconv.ParseInt(f[len(f)-1], 10, 64); err == nil {
				n = v
			}
		}
	}
	return n
}

// --- table metadata ---

var reTable = regexp.MustCompile(`^[A-Za-z0-9_$ -]{1,128}(\.[A-Za-z0-9_$ -]{1,128})?$`)

type tableInfo struct {
	Name string
	Rows string
}

func (s *Server) tables(ctx context.Context, r *http.Request, t dbTarget) ([]tableInfo, error) {
	q := map[string]string{
		api.EngineMariaDB:  "SELECT table_name, table_rows FROM information_schema.tables WHERE table_schema = DATABASE() ORDER BY table_name",
		api.EnginePostgres: "SELECT CASE WHEN schemaname = 'public' THEN relname ELSE schemaname || '.' || relname END, n_live_tup FROM pg_stat_user_tables ORDER BY 1",
		"sqlite":           "SELECT name, NULL FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name",
	}[t.Engine]
	res, err := s.runQuery(ctx, r, t, q, false)
	var out []tableInfo
	for _, row := range res.Rows {
		if len(row) == 2 && row[0] != nil {
			ti := tableInfo{Name: *row[0]}
			if row[1] != nil {
				ti.Rows = *row[1]
			}
			out = append(out, ti)
		}
	}
	return out, err
}

// ident quotes a table name that already matched reTable and exists.
func ident(engine, name string) string {
	if engine == api.EngineMariaDB {
		return "`" + name + "`"
	}
	if schema, table, ok := strings.Cut(name, "."); ok && engine == api.EnginePostgres {
		return `"` + schema + `"."` + table + `"`
	}
	return `"` + name + `"`
}

func structureSQL(engine, name string) string {
	switch engine {
	case api.EngineMariaDB:
		return "SELECT column_name AS `column`, column_type AS type, is_nullable AS nullable, column_key AS `key`, column_default AS `default`, extra FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = '" + name + "' ORDER BY ordinal_position"
	case api.EnginePostgres:
		schema, table, ok := strings.Cut(name, ".")
		if !ok {
			schema, table = "public", name
		}
		return "SELECT column_name AS column, data_type AS type, is_nullable AS nullable, column_default AS default FROM information_schema.columns WHERE table_schema = '" + schema + "' AND table_name = '" + table + "' ORDER BY ordinal_position"
	}
	return `PRAGMA table_info("` + name + `")`
}

// --- pages ---

func (s *Server) databasesPage(w http.ResponseWriter, r *http.Request) {
	var st api.DBStatus
	err := s.root.Do(r.Context(), actor(r), "GET", "/db", nil, &st)
	var sites []api.Site
	s.root.Do(r.Context(), actor(r), "GET", "/sites", nil, &sites)
	s.render(w, r, "databases", "Databases", map[string]any{"St": st, "Sites": sites, "Error": errStr(err)})
}

func (s *Server) createDatabase(w http.ResponseWriter, r *http.Request) {
	in := api.Database{Engine: r.PostFormValue("engine"), Name: strings.TrimSpace(r.PostFormValue("name")), Site: r.PostFormValue("site")}
	var out map[string]string
	msg := "Database " + in.Name + " created."
	if err := s.root.Do(r.Context(), actor(r), "POST", "/db", in, &out); err != nil {
		msg = "Not created: " + err.Error()
	} else if out["note"] != "" {
		msg += " " + out["note"]
	}
	s.back(w, r, "/databases", msg)
}

func (s *Server) installEngine(w http.ResponseWriter, r *http.Request) {
	e := r.PathValue("engine")
	if !api.ValidEngine(e) && e != "sqlite" {
		http.NotFound(w, r)
		return
	}
	_, logText, err := s.runOp(r.Context(), actor(r), "/db/install/"+e, nil)
	s.frag(w, "op-result", map[string]any{"OK": err == nil, "Msg": e + " is installed and tuned for a small server. Refresh to continue.", "Err": errStr(err), "Log": logText})
}

func (s *Server) dropDatabase(w http.ResponseWriter, r *http.Request) {
	e, n := r.PathValue("engine"), r.PathValue("name")
	if !api.ValidEngine(e) || !api.ValidDBName(n) {
		http.NotFound(w, r)
		return
	}
	if r.PostFormValue("confirm") != n {
		s.back(w, r, "/databases/"+e+"/"+n, "Type the database name to confirm.")
		return
	}
	msg := "Database " + n + " deleted."
	if err := s.root.Do(r.Context(), actor(r), "DELETE", "/db/"+e+"/"+n, nil, nil); err != nil {
		msg = "Not deleted: " + err.Error()
	}
	s.back(w, r, "/databases", msg)
}

func (s *Server) sqliteFilesFrag(w http.ResponseWriter, r *http.Request) {
	site := r.URL.Query().Get("site")
	var files []string
	var err error
	if api.ValidName(site) {
		err = s.root.Do(r.Context(), actor(r), "GET", "/sites/"+site+"/sqlite", nil, &files)
	}
	s.frag(w, "sqlite-files", map[string]any{"Site": site, "Files": files, "Err": errStr(err)})
}

func (s *Server) browsePage(w http.ResponseWriter, r *http.Request) {
	t, ok := s.target(w, r)
	if !ok {
		return
	}
	tables, err := s.tables(r.Context(), r, t)
	d := map[string]any{"T": t, "Tables": tables, "Error": errStr(err), "Table": ""}
	if name := r.URL.Query().Get("table"); name != "" {
		if !reTable.MatchString(name) || !slices.ContainsFunc(tables, func(ti tableInfo) bool { return ti.Name == name }) {
			d["Error"] = "no such table"
		} else {
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			page = max(page, 0)
			cols, err1 := s.runQuery(r.Context(), r, t, structureSQL(t.Engine, name), false)
			rows, err2 := s.runQuery(r.Context(), r, t, fmt.Sprintf("SELECT * FROM %s LIMIT 50 OFFSET %d", ident(t.Engine, name), page*50), false)
			d["Table"], d["Cols"], d["Rows"], d["Page"] = name, cols, rows, page
			d["Error"] = errStr(errors.Join(err1, err2))
			d["Next"] = len(rows.Rows) == 50
		}
	}
	s.render(w, r, "db_browse", t.Label(), d)
}

func (s *Server) queryFrag(w http.ResponseWriter, r *http.Request) {
	t, ok := s.target(w, r)
	if !ok {
		return
	}
	q := strings.TrimSpace(r.PostFormValue("sql"))
	if q == "" || len(q) > 64<<10 {
		s.frag(w, "query-result", map[string]any{"Err": "enter a query (up to 64 KB)"})
		return
	}
	start := time.Now()
	res, err := s.runQuery(r.Context(), r, t, q, true)
	s.frag(w, "query-result", map[string]any{"R": res, "Err": errStr(err), "Took": time.Since(start).Round(time.Millisecond).String()})
}

func dumpCmd(ctx context.Context, t dbTarget, restore bool) *exec.Cmd {
	var cmd *exec.Cmd
	switch {
	case t.Engine == api.EngineMariaDB && restore:
		cmd = exec.CommandContext(ctx, "mariadb", "-h", "127.0.0.1", "-u", t.Name, t.Name)
	case t.Engine == api.EngineMariaDB:
		cmd = exec.CommandContext(ctx, "mariadb-dump", "-h", "127.0.0.1", "-u", t.Name, "--single-transaction", "--no-tablespaces", "--routines", "--triggers", t.Name)
	case restore:
		cmd = exec.CommandContext(ctx, "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-U", t.Name, "-d", t.Name)
	default:
		cmd = exec.CommandContext(ctx, "pg_dump", "-h", "127.0.0.1", "-U", t.Name, "--no-owner", "--no-privileges", t.Name)
	}
	cmd.Env = []string{"PATH=/usr/bin:/bin", "MYSQL_PWD=" + t.pw, "PGPASSWORD=" + t.pw, "HOME=/nonexistent", "LANG=C.UTF-8"}
	return cmd
}

func (s *Server) exportDB(w http.ResponseWriter, r *http.Request) {
	t, ok := s.target(w, r)
	if !ok {
		return
	}
	fname := t.Name + "-" + time.Now().UTC().Format("20060102-150405") + ".sql"
	w.Header().Set("Content-Type", "application/sql")
	w.Header().Set("Content-Disposition", `attachment; filename="`+fname+`"`)
	if t.Engine == "sqlite" {
		s.pipe(w, r, "GET", "/sites/"+t.Name+"/sqlite/dump?path="+url.QueryEscape(t.Path), nil)
		return
	}
	cmd := dumpCmd(r.Context(), t, false)
	cmd.Stdout = w
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(w, "\n-- gripen: export failed: %v %s\n", err, strings.ReplaceAll(stderr.String(), "\n", " "))
	}
}

func (s *Server) importDB(w http.ResponseWriter, r *http.Request) {
	t, ok := s.target(w, r)
	if !ok || t.Engine == "sqlite" {
		if ok {
			s.frag(w, "op-result", map[string]any{"Err": "import into SQLite with the SQL console"})
		}
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<30)
	mr, err := r.MultipartReader()
	var part io.Reader
	for err == nil {
		p, e := mr.NextPart()
		if e != nil {
			break
		}
		if p.FormName() == "file" && p.FileName() != "" {
			part = p
			break
		}
	}
	if part == nil {
		s.frag(w, "op-result", map[string]any{"Err": "choose a .sql file"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	cmd := dumpCmd(ctx, t, true)
	var out tailBuffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = part, &out, &out
	err = cmd.Run()
	s.frag(w, "op-result", map[string]any{"OK": err == nil, "Msg": "Import finished.", "Err": errStr(err), "Log": out.String()})
}
