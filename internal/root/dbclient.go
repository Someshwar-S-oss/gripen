package root

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"gripen/internal/api"
)

// The mariadb and psql clients obey backslash commands found in their input:
// \! runs a shell command, \o and \copy write files. A dump being imported
// or a query typed in the panel is input, so the clients never run as root
// or as gripen-web. They run as gripen-sql, a user that owns nothing, in a
// throwaway scope that is stopped when the client exits, and they log in as
// the database's own user.

const sqlUser = "gripen-sql"

var sqlUserMu sync.Mutex

func ensureSQLUser() (sysUser, error) {
	sqlUserMu.Lock()
	defer sqlUserMu.Unlock()
	if u, err := lookupUser(sqlUser); err == nil {
		return u, nil
	}
	if err := run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent",
		"--shell", "/usr/sbin/nologin", "--comment", "gripen database clients", sqlUser); err != nil {
		return sysUser{}, err
	}
	return lookupUser(sqlUser)
}

// mariadbSandbox reports whether the client has --sandbox (MariaDB 10.5.25,
// 10.6.18, 10.11.8, 11.4.2 and later), which turns the shell and file
// commands off as well.
var mariadbSandbox = sync.OnceValue(func() bool {
	out, _ := exec.Command("mariadb", "--help").Output()
	return strings.Contains(string(out), "--sandbox")
})

var reNullMark = regexp.MustCompile(`^NULL-[0-9a-f]{24}$`)

// clientArgs is the client command for one mode. Every argument is built
// here from the database record; the caller only picks the mode.
func clientArgs(d *dbRecord, mode string, q url.Values) (string, []string, error) {
	n := d.Name
	if d.Engine == api.EngineMariaDB {
		args := []string{"--no-defaults"}
		if mariadbSandbox() {
			args = append(args, "--sandbox")
		}
		args = append(args, "-h", "127.0.0.1", "-u", n)
		switch mode {
		case "query":
			return "mariadb", append(args, "--default-character-set=utf8mb4", "--xml", "--binary-as-hex", n), nil
		case "import":
			return "mariadb", append(args, n), nil
		case "export":
			return "mariadb-dump", []string{"--no-defaults", "-h", "127.0.0.1", "-u", n,
				"--single-transaction", "--no-tablespaces", "--routines", "--triggers", n}, nil
		}
		return "", nil, errors.New("bad client mode")
	}
	conn := []string{"-h", "127.0.0.1", "-U", n, "-d", n}
	switch mode {
	case "query":
		null := q.Get("null")
		if !reNullMark.MatchString(null) {
			return "", nil, errors.New("bad NULL marker")
		}
		args := append([]string{"-X", "-v", "ON_ERROR_STOP=1"}, conn...)
		args = append(args, "--csv", "-P", "null="+null)
		if q.Get("rows") == "1" {
			args = append(args, "-q") // no command tag after the rows
		}
		return "psql", args, nil
	case "import":
		return "psql", append([]string{"-X", "-q", "-v", "ON_ERROR_STOP=1"}, conn...), nil
	case "export":
		return "pg_dump", []string{"-h", "127.0.0.1", "-U", n, "--no-owner", "--no-privileges", n}, nil
	}
	return "", nil, errors.New("bad client mode")
}

// runClient runs a database client as gripen-sql and stops its scope
// afterwards, so nothing a \! started outlives it.
func runClient(ctx context.Context, d *dbRecord, name string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	u, err := ensureSQLUser()
	if err != nil {
		return err
	}
	b := make([]byte, 6)
	rand.Read(b)
	unit := "gripen-sql-" + hex.EncodeToString(b)
	cmd := exec.CommandContext(ctx, "systemd-run", append([]string{"--scope", "--quiet", "--collect", "--unit=" + unit,
		"--uid=" + strconv.Itoa(u.uid), "--gid=" + strconv.Itoa(u.gid), "--", name}, args...)...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "LANG=C.UTF-8", "MYSQL_PWD=" + d.Password, "PGPASSWORD=" + d.Password}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	run("systemctl", "stop", unit+".scope")
	return err
}

// dbClient runs a client for gripen-web's database browser: the request
// body is the client's stdin, the response its stdout, and a failure's
// stderr arrives last, base64 in the X-Client-Error trailer.
func (s *Server) dbClient(w http.ResponseWriter, r *http.Request) {
	d, err := s.dbRecord(r)
	if err != nil {
		reply(w, nil, err)
		return
	}
	name, args, err := clientArgs(d, r.URL.Query().Get("mode"), r.URL.Query())
	if err != nil {
		reply(w, nil, err)
		return
	}
	http.NewResponseController(w).EnableFullDuplex() // stdout flows while stdin is still arriving
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Trailer", api.ClientErrTrailer)
	var stderr tailWriter
	err = runClient(r.Context(), d, name, args, http.MaxBytesReader(w, r.Body, 1<<30), w, &stderr)
	if err != nil {
		msg := strings.TrimSpace(string(stderr.b))
		if msg == "" {
			msg = err.Error()
		}
		w.Header().Set(api.ClientErrTrailer, base64.StdEncoding.EncodeToString([]byte(msg)))
	}
}

// tailWriter keeps the last 16 KiB written to it and never fails.
type tailWriter struct{ b []byte }

func (t *tailWriter) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 16<<10 {
		t.b = t.b[len(t.b)-16<<10:]
	}
	return len(p), nil
}
