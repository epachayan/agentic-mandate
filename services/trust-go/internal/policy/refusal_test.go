package policy

import (
	"net/http"
	"testing"
)

// Each refusal constructor carries its contract type and the HTTP status the API answers with.
func TestRefusalConstructors(t *testing.T) {
	cases := []struct {
		refusal *Refusal
		typ     string
		status  int
	}{
		{RefuseInvalid("x"), InvalidRequest, http.StatusBadRequest},
		{RefuseParent("x"), ParentInvalid, http.StatusUnprocessableEntity},
		{RefuseBlocked("the user"), PrincipalBlocked, http.StatusForbidden},
		{RefuseRenewal("x"), RenewNotPermitted, http.StatusForbidden},
		{RefuseRevocation("x"), RevokeNotPermitted, http.StatusForbidden},
		{RefuseRateLimited(), RateLimited, http.StatusTooManyRequests},
	}
	for _, tc := range cases {
		if tc.refusal.Type != tc.typ || tc.refusal.Status != tc.status {
			t.Errorf("%s: got %s/%d, want %s/%d", tc.typ, tc.refusal.Type, tc.refusal.Status, tc.typ, tc.status)
		}
	}
	if got := RefuseBlocked("the user").Detail; got != "the user is blocked by an operator revocation" {
		t.Errorf("blocked detail %q", got)
	}
}
