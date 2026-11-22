package httpapi

import "net/http"

// trustBundle serves the root and intermediate certificates consumers verify delegations against.
func (s *Server) trustBundle(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(s.BundlePEM)
}

// jwks serves the keys that sign revocation lists and checkpoints.
func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, s.JWKS)
}
