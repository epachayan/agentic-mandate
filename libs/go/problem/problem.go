// Package problem writes RFC 9457 problem details, the error body of every internal HTTP API.
package problem

import (
	"encoding/json"
	"net/http"
)

// TypeBase prefixes every problem type; the suffix is the stable machine-readable name.
const TypeBase = "https://errors.mandate.internal/"

// Write sends a problem details response with the given status, type name and human detail.
func Write(w http.ResponseWriter, r *http.Request, status int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type": TypeBase + typ, "title": http.StatusText(status), "status": status,
		"detail": detail, "instance": r.URL.Path,
	})
}
