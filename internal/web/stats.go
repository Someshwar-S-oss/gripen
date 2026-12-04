package web

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// 24 h of 1-minute points, kept in memory.
// ponytail: history resets when gripen-web restarts; persist if anyone misses it.
const histLen = 1440

type point struct{ CPU, Mem, Load, Net float32 }

type Snapshot struct {
	CPU                  float64
	MemUsed, MemTotal    uint64
	Load1, Load5, Load15 float64
	DiskUsed, DiskTotal  uint64
	RxRate, TxRate       float64 // bytes/s
	Uptime               time.Duration
	Cores                int
	Hist                 []point
	SelfRSS              uint64
}

type stats struct {
	mu   sync.Mutex
	cur  Snapshot
	hist []point
}

func newStats() *stats {
	s := &stats{}
	s.sample(0, 0, 0, 0, 0)
	return s
}

func (s *stats) snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cur
	c.Hist = append([]point(nil), s.hist...)
	return c
}

func (s *stats) run() {
	busy, total := readCPU()
	rx, tx := readNet()
	var acc point
	n := 0
	for range time.Tick(10 * time.Second) {
		b2, t2 := readCPU()
		rx2, tx2 := readNet()
		s.sample(b2-busy, t2-total, rx2-rx, tx2-tx, 10)
		busy, total, rx, tx = b2, t2, rx2, tx2

		s.mu.Lock()
		c := s.cur
		s.mu.Unlock()
		acc.CPU += float32(c.CPU)
		acc.Mem += float32(c.MemUsed) / float32(max(c.MemTotal, 1)) * 100
		acc.Load += float32(c.Load1)
		acc.Net += float32(c.RxRate + c.TxRate)
		if n++; n == 6 {
			p := point{acc.CPU / 6, acc.Mem / 6, acc.Load / 6, acc.Net / 6}
			s.mu.Lock()
			s.hist = append(s.hist, p)
			if len(s.hist) > histLen {
				s.hist = s.hist[len(s.hist)-histLen:]
			}
			s.mu.Unlock()
			acc, n = point{}, 0
		}
	}
}

func (s *stats) sample(dBusy, dTotal, dRx, dTx uint64, secs float64) {
	c := Snapshot{Cores: runtime.NumCPU()}
	if dTotal > 0 {
		c.CPU = float64(dBusy) / float64(dTotal) * 100
	}
	if secs > 0 {
		c.RxRate, c.TxRate = float64(dRx)/secs, float64(dTx)/secs
	}
	mem := readKV("/proc/meminfo")
	c.MemTotal = mem["MemTotal"] * 1024
	c.MemUsed = c.MemTotal - mem["MemAvailable"]*1024
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			c.Load1, _ = strconv.ParseFloat(f[0], 64)
			c.Load5, _ = strconv.ParseFloat(f[1], 64)
			c.Load15, _ = strconv.ParseFloat(f[2], 64)
		}
	}
	var fs syscall.Statfs_t
	if syscall.Statfs("/", &fs) == nil {
		c.DiskTotal = fs.Blocks * uint64(fs.Bsize)
		c.DiskUsed = c.DiskTotal - fs.Bavail*uint64(fs.Bsize)
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		up, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
		c.Uptime = time.Duration(up) * time.Second
	}
	c.SelfRSS = readKV("/proc/self/status")["VmRSS"] * 1024
	s.mu.Lock()
	s.cur = c
	s.mu.Unlock()
}

// readKV parses "Key: 123 kB" files like /proc/meminfo.
func readKV(path string) map[string]uint64 {
	out := map[string]uint64{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if f := strings.Fields(v); ok && len(f) > 0 {
			out[k], _ = strconv.ParseUint(f[0], 10, 64)
		}
	}
	return out
}

func readCPU() (busy, total uint64) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return
	}
	line, _, _ := strings.Cut(string(b), "\n")
	for i, f := range strings.Fields(line)[1:] {
		v, _ := strconv.ParseUint(f, 10, 64)
		if i < 8 { // user nice system idle iowait irq softirq steal
			total += v
			if i != 3 && i != 4 {
				busy += v
			}
		}
	}
	return
}

func readNet() (rx, tx uint64) {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n")[2:] {
		name, rest, ok := strings.Cut(line, ":")
		f := strings.Fields(rest)
		if !ok || strings.TrimSpace(name) == "lo" || len(f) < 9 {
			continue
		}
		r, _ := strconv.ParseUint(f[0], 10, 64)
		t, _ := strconv.ParseUint(f[8], 10, 64)
		rx, tx = rx+r, tx+t
	}
	return
}

// spark renders one series as SVG polyline points in a 300x48 box. fixed>0
// pins the top of the scale (e.g. 100 for percentages).
