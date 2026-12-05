package api

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Usage is a site's live resource use, read from its systemd cgroup(s).
type Usage struct {
	Mem     uint64 `json:"mem"`      // bytes
	MemMax  uint64 `json:"mem_max"`  // bytes, 0 = no limit
	CPUUsec uint64 `json:"cpu_usec"` // cumulative CPU time
}

// FeedEvent is a site event in root's server-wide feed, which gripen-web
// polls to send alerts.
type FeedEvent struct {
	Seq  int64  `json:"seq"`
	Site string `json:"site"`
	Event
}

type Feed struct {
	Latest int64       `json:"latest"`
	Events []FeedEvent `json:"events"`
}

// --- firewall ---

type Firewall struct {
	Enabled    bool     `json:"enabled"`
	Rules      []FwRule `json:"rules"`
	Cloudflare bool     `json:"cloudflare"` // trust CF-Connecting-IP from Cloudflare's ranges

	// Filled in by root on read.
	Locked  []string   `json:"locked,omitempty"`  // always-open ports, e.g. "22/tcp (SSH)"
	Pending *time.Time `json:"pending,omitempty"` // an unconfirmed change reverts at this time
	Active  bool       `json:"active,omitempty"`  // the gripen nftables table is loaded
	UFW     bool       `json:"ufw,omitempty"`     // ufw is also active
}

type FwRule struct {
	Port  string `json:"port"`  // "8080" or "6000-6010"
	Proto string `json:"proto"` // tcp or udp
	From  string `json:"from"`  // CIDR or address; empty = anywhere
	Note  string `json:"note,omitempty"`
}

var reNote = regexp.MustCompile(`^[A-Za-z0-9 ._,:()/-]{0,60}$`)

// Normalize validates a rule; every field ends up in an nftables file.
func (r *FwRule) Normalize() error {
	r.Port, r.Proto, r.From, r.Note = strings.TrimSpace(r.Port), strings.ToLower(strings.TrimSpace(r.Proto)), strings.TrimSpace(r.From), strings.TrimSpace(r.Note)
	if r.Proto == "" {
		r.Proto = "tcp"
	}
	if r.Proto != "tcp" && r.Proto != "udp" {
		return errors.New("protocol must be tcp or udp")
	}
	lo, hi, isRange := strings.Cut(r.Port, "-")
	a, err1 := strconv.Atoi(lo)
	b := a
	var err2 error
	if isRange {
		b, err2 = strconv.Atoi(hi)
	}
	if err1 != nil || err2 != nil || a < 1 || b > 65535 || b < a {
		return fmt.Errorf("bad port %q", r.Port)
	}
	r.Port = strconv.Itoa(a) // canonical form; nft gets exactly this
	if isRange {
		r.Port += "-" + strconv.Itoa(b)
	}
	if r.From != "" {
		if p, err := netip.ParsePrefix(r.From); err == nil {
			r.From = p.Masked().String()
		} else if ip, err := netip.ParseAddr(r.From); err == nil {
			r.From = ip.String()
		} else {
			return fmt.Errorf("bad source %q: use an IP or CIDR", r.From)
		}
	}
	if !reNote.MatchString(r.Note) {
		return errors.New("note: letters, digits and simple punctuation only")
	}
	return nil
}

// --- databases ---

const (
	EngineMariaDB  = "mariadb"
	EnginePostgres = "postgresql"
)

type Database struct {
	Engine   string `json:"engine"`
	Name     string `json:"name"` // also the database user
	Site     string `json:"site,omitempty"`
	Size     int64  `json:"size,omitempty"`
	Password string `json:"password,omitempty"` // only from the credentials call
}

type DBStatus struct {
	Engines   map[string]string `json:"engines"` // engine -> "", "installed", "running"
	SQLite    bool              `json:"sqlite"`  // sqlite3 CLI present
	Databases []Database        `json:"databases"`
}

var reDB = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)

func ValidDBName(n string) bool { return reDB.MatchString(n) }

func ValidEngine(e string) bool { return e == EngineMariaDB || e == EnginePostgres }

// ValidSQLitePath accepts a relative path inside a site directory.
func ValidSQLitePath(p string) bool {
	if p == "" || len(p) > 300 || strings.ContainsAny(p, "\x00\n\r") || strings.HasPrefix(p, "/") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	top, _, _ := strings.Cut(p, "/")
	return top == "shared" || top == "current" || top == "home"
}

// ClientErrTrailer carries a database client's stderr (base64) when it
// failed; root's client stream sends it after the output.
const ClientErrTrailer = "X-Client-Error"

// QueryResult is a result set for the database browser. A nil cell is NULL.
type QueryResult struct {
	Columns   []string    `json:"columns"`
	Rows      [][]*string `json:"rows"`
	Affected  int64       `json:"affected"`
	Truncated bool        `json:"truncated"`
}

// SQLiteQuery asks root to run SQL against a site's SQLite file, as the
// site user.
type SQLiteQuery struct {
	Path  string `json:"path"`
	SQL   string `json:"sql"`
	Write bool   `json:"write"` // false opens the file read-only
}

// --- updates ---

type UpdateInfo struct {
	Configured bool   `json:"configured"` // binary was built with an update key and URL
	Current    string `json:"current"`
	Latest     string `json:"latest,omitempty"`
	Available  bool   `json:"available"`
	Error      string `json:"error,omitempty"`
}

// NewerVersion reports whether a is a higher version than b ("v1.2.3").
// Anything that doesn't parse is never newer.
func NewerVersion(a, b string) bool {
	pa, oka := parseVersion(a)
	pb, okb := parseVersion(b)
	if !oka {
		return false
	}
	if !okb {
		return true
	}
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// Panel is the server's own address. With Host set, Caddy serves the panel at
// https://Host/admin/ (with a real certificate) and every site at
// https://Host/SITE/. Port keeps the direct HTTPS listener on :2610 as well.
type Panel struct {
	Host string `json:"host,omitempty"`
	Port bool   `json:"port"`
}

// PanelPath is where the panel lives behind Caddy and on :2610 alike.
const PanelPath = "/admin"
