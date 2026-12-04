package root

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gripen/internal/api"
)

// events returns feed entries after ?after=N. gripen-web polls this to send
// alerts; the feed lives in memory, so after a restart Latest starts over
// and web resynchronises.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	s.mu.Lock()
	out := api.Feed{Latest: s.seq, Events: []api.FeedEvent{}}
	for _, e := range s.feed {
		if e.Seq > after {
			out.Events = append(out.Events, e)
		}
	}
	s.mu.Unlock()
	reply(w, out, nil)
}

const cgroupRoot = "/sys/fs/cgroup/system.slice"

// usage reads each app's memory and CPU from its cgroup. During a
// blue-green switch both slots count.
func (s *Server) usage(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	sites := s.list()
	s.mu.Unlock()
	out := map[string]api.Usage{}
	for _, st := range sites {
		if !st.HasService() {
			continue
		}
		var u api.Usage
		for _, slot := range []string{"a", "b"} {
			dir := filepath.Join(cgroupRoot, unitFor(st, slot))
			u.Mem += readUint(filepath.Join(dir, "memory.current"))
			if b, err := os.ReadFile(filepath.Join(dir, "cpu.stat")); err == nil {
				for _, line := range strings.Split(string(b), "\n") {
					if v, ok := strings.CutPrefix(line, "usage_usec "); ok {
						n, _ := strconv.ParseUint(v, 10, 64)
						u.CPUUsec += n
					}
				}
			}
		}
		u.MemMax = uint64(st.MemoryMB) << 20
		out[st.Name] = u
	}
	reply(w, out, nil)
}

func readUint(p string) uint64 {
	b, err := os.ReadFile(p)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n
}
