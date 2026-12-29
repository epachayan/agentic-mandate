package httpapi

import (
	"net/http"
	"slices"

	"github.com/epachayan/agentic-mandate/libs/go/problem"
)

// monitorRoutes is everything a log monitor may call (ADR D37). Audit entries, which name users and
// runs, are not in it.
var monitorRoutes = []string{
	"GET /v1/audit/checkpoint",
	"GET /v1/audit/consistency",
}

// confineMonitors refuses a monitor on every other route, including routes added later.
func (s *Server) confineMonitors(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, _, err := s.peer(r); err == nil && slices.Contains(s.Monitors, id) {
			if _, route := mux.Handler(r); !slices.Contains(monitorRoutes, route) {
				problem.Write(w, r, http.StatusForbidden, "monitor_read_only", "a log monitor may read only signed tree heads and consistency proofs")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}
