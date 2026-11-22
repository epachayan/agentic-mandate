package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/epachayan/agentic-mandate/libs/go/problem"
)

// internalError logs err and answers 500 without detail.
func internalError(w http.ResponseWriter, r *http.Request, err error) {
	slog.ErrorContext(r.Context(), "internal error", "err", err, "path", r.URL.Path)
	problem.Write(w, r, http.StatusInternalServerError, "internal", "internal error")
}

// writeJSON answers with v encoded as JSON.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// decodeStrict decodes exactly one JSON value into into: unknown fields, duplicate keys and
// anything after the value (another value or a stray delimiter) are errors (contracts section 7,
// CXR-19).
func decodeStrict(body []byte, into any) error {
	if err := noDuplicateKeys(body); err != nil {
		return fmt.Errorf("body: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("body: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("body: trailing data")
	}
	return nil
}

// jsonFrame is one open object or array while noDuplicateKeys walks the tokens.
type jsonFrame struct {
	object bool
	keys   map[string]bool
	key    bool // the next string token in this object is a key
}

// noDuplicateKeys walks the JSON tokens and fails on a repeated key in any object.
func noDuplicateKeys(body []byte) error {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	var stack []*jsonFrame
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		var top *jsonFrame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				if top != nil && top.object {
					top.key = true
				}
				stack = append(stack, &jsonFrame{object: v == '{', keys: map[string]bool{}, key: v == '{'})
			default:
				stack = stack[:len(stack)-1]
			}
			continue
		case string:
			if top != nil && top.object && top.key {
				if top.keys[v] {
					return fmt.Errorf("duplicate key %q", v)
				}
				top.keys[v] = true
				top.key = false
				continue
			}
		}
		if top != nil && top.object {
			top.key = true
		}
	}
}
