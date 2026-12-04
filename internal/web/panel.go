package web

import (
	"context"
	"net/http"
	"strings"

	"gripen/internal/api"
)

// panel is the server's own address (host and whether :2610 is open).
func (s *Server) panel(ctx context.Context, who string) api.Panel {
	var p api.Panel
	s.root.Do(ctx, who, "GET", "/panel", nil, &p)
	return p
}

func (s *Server) savePanel(w http.ResponseWriter, r *http.Request) {
	in := api.Panel{Host: strings.TrimSpace(r.PostFormValue("host")), Port: r.PostFormValue("port") == "on"}
	var out map[string]bool
	if err := s.root.Do(r.Context(), actor(r), "PUT", "/panel", in, &out); err != nil {
		s.back(w, r, "/settings#address", "Not changed: "+err.Error())
		return
	}
	msg := "Server address saved."
	if in.Host != "" {
		msg += " The panel is at https://" + in.Host + Base + "/ and each site at https://" + in.Host + "/NAME/ once Caddy has its certificate (a few seconds; ports 80 and 443 must be open)."
	}
	if out["restart"] {
		msg += " The panel restarts now to change its port; reload in a few seconds."
	}
	// Moving to the new address is the user's call: they may be on the old one.
	s.back(w, r, "/settings#address", msg)
}

func (s *Server) engineAction(w http.ResponseWriter, r *http.Request) {
	e, a := r.PathValue("engine"), r.PathValue("action")
	if !api.ValidEngine(e) || (a != "start" && a != "stop") {
		http.NotFound(w, r)
		return
	}
	label := map[string]string{api.EngineMariaDB: "MariaDB", api.EnginePostgres: "PostgreSQL"}[e]
	msg := label + map[string]string{"start": " is running and starts at boot.", "stop": " is stopped and won't start at boot. Its data is kept."}[a]
	if err := s.root.Do(r.Context(), actor(r), "POST", "/db/engine/"+e+"/"+a, nil, nil); err != nil {
		msg = "Couldn't " + a + " " + label + ": " + err.Error()
	}
	s.back(w, r, "/databases", msg)
}
