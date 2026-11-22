// Package delegation verifies Mandate agent certificates (contracts/delegation.md section 6).
//
// The rules R1 to R11 run in the contract's order and the first failure wins. The same package is
// the oracle the trust authority uses to check a parent before it issues a child, and it is held
// to contracts/testdata/delegation-vectors.json together with the Python and C# verifiers.
package delegation

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Contract constants.
const (
	ClaimsOIDString = "2.25.319905057644264469046240087723214167632"
	HeaderName      = "Mandate-Delegation"
	MaxHeaderBytes  = 8192
	MaxEntryDER     = 2048
	Leeway          = 30 * time.Second
	DefaultStale    = 30 * time.Second
	ScopePayments   = "payments:initiate"
)

// claimsOID is how the claims extension appears after ParseCertificate (see oidshim.go).
var claimsOID = PlaceholderOID

// Reasons, one per failure (contracts section 6).
const (
	Malformed              = "malformed"
	UntrustedPath          = "untrusted_path"
	NotYetValid            = "not_yet_valid"
	Expired                = "expired"
	BadSignature           = "bad_signature"
	BadSAN                 = "bad_san"
	BadExtension           = "bad_extension"
	LineageInvalid         = "lineage_invalid"
	ScopeWidening          = "scope_widening"
	TTLExceedsParent       = "ttl_exceeds_parent"
	CeilingExceedsParent   = "ceiling_exceeds_parent"
	CurrencyMismatchParent = "currency_mismatch_parent"
	RevocationStale        = "revocation_stale"
	Revoked                = "revoked"
	PeerMismatch           = "peer_mismatch"
	SubMismatch            = "sub_mismatch"
	ScopeMissing           = "scope_missing"
	KindMismatch           = "kind_mismatch"
	PayeeMismatch          = "payee_mismatch"
	CurrencyMismatch       = "currency_mismatch"
	AmountExceeds          = "amount_exceeds"
)

// Kinds of agent certificate (contracts section 4).
const (
	KindRun     = "run"     // a run agent, issued to a workload for one run
	KindPayment = "payment" // a payment sub-agent under a run certificate, for one payee
)

// Scopes is the scope vocabulary of contracts/tokens.md that may appear in claims.
var Scopes = []string{"approvals:request", "mail:read", "notify:send", "payees:read", "payments:initiate"}

// Claims of an agent certificate (contracts section 4). Money fields are zero when absent.
type Claims struct {
	V              int      `json:"v"`
	Kind           string   `json:"kind"`
	Sub            string   `json:"sub"`
	Workload       string   `json:"workload"`
	RunID          string   `json:"run_id"`
	Scopes         []string `json:"scopes"`
	Currency       string   `json:"currency,omitempty"`
	MaxAmountMinor int64    `json:"max_amount_minor,omitempty"`
	PayeeID        string   `json:"payee_id,omitempty"`
	ParentSerial   string   `json:"parent_serial,omitempty"`
	JTI            string   `json:"jti"`
}

// HasScope reports whether s is in the claims' scopes.
func (c Claims) HasScope(s string) bool { return slices.Contains(c.Scopes, s) }

// Canonical returns the canonical JSON encoding (sorted keys, no whitespace).
func (c Claims) Canonical() []byte {
	m := map[string]any{"v": c.V, "kind": c.Kind, "sub": c.Sub, "workload": c.Workload, "run_id": c.RunID,
		"scopes": c.Scopes, "jti": c.JTI}
	if c.Currency != "" {
		m["currency"] = c.Currency
	}
	if c.MaxAmountMinor != 0 {
		m["max_amount_minor"] = c.MaxAmountMinor
	}
	if c.PayeeID != "" {
		m["payee_id"] = c.PayeeID
	}
	if c.ParentSerial != "" {
		m["parent_serial"] = c.ParentSerial
	}
	return canonical(m)
}

// Revocation is the verifier's current revocation state.
type Revocation struct {
	Serials  map[string]bool
	IssuedAt time.Time // of the newest signed list
}

// Payment is the payment part of a request.
type Payment struct {
	PayeeID     string
	Currency    string
	AmountMinor int64
}

// Request describes what the presented delegation is used for.
type Request struct {
	Scope   string
	Payment *Payment
}

// Input to Verify.
type Input struct {
	Header       string
	Roots        []*x509.Certificate // exactly one root expected
	Intermediate []*x509.Certificate // current trust authority intermediates
	Now          time.Time
	Revocation   Revocation
	MaxStaleness time.Duration
	PeerID       string
	TokenSub     string
	Request      Request

	// ParentCheck runs R1 to R10 only. The trust authority sets it when it checks a parent run
	// certificate before issuing a child: the parent is evidence, not the certificate that acts,
	// so how it would be used (R11) does not apply. Consumers never set it.
	ParentCheck bool

	skip map[string]bool // rule ids to skip; mutation tests only
}

// Result of Verify. On success Leaf and Parent (payment only) carry the claims.
type Result struct {
	OK           bool
	Reason       string
	Rule         string
	Leaf         Claims
	Parent       *Claims
	Serials      []string // leaf, [parent,] intermediate
	LeafNotAfter time.Time
	LeafCert     *x509.Certificate
}

type reject struct{ rule, reason string }

type state struct {
	in     *Input
	ders   [][]byte
	certs  []*x509.Certificate
	claims []Claims
	root   *x509.Certificate
}

func (s *state) agents() []*x509.Certificate { return s.certs[:len(s.certs)-1] }
func (s *state) inter() *x509.Certificate    { return s.certs[len(s.certs)-1] }
func (s *state) parent() *x509.Certificate {
	if len(s.certs) == 3 {
		return s.certs[1]
	}
	return nil
}

type rule struct {
	id string
	fn func(*state, bool) *reject
}

var rules = []rule{
	{"R1", r1}, {"R2", r2}, {"R3", r3}, {"R4", r4}, {"R5", r5}, {"R6", r6},
	{"R7", r7}, {"R8", r8}, {"R9", r9}, {"R10", r10}, {"R11", r11},
}

// Verify runs R1 to R11. It never panics on hostile input.
func Verify(in Input) (res Result) {
	defer func() {
		if v := recover(); v != nil { // only reachable when a rule is skipped by a mutation test
			res = Result{Reason: fmt.Sprintf("error:%v", v)}
		}
	}()
	if in.MaxStaleness == 0 {
		in.MaxStaleness = DefaultStale
	}
	s := &state{in: &in}
	for _, r := range rules {
		if r.id == "R11" && in.ParentCheck {
			continue
		}
		if rej := r.fn(s, !in.skip[r.id]); rej != nil {
			return Result{Reason: rej.reason, Rule: rej.rule}
		}
	}
	res = Result{OK: true, Reason: "accept", Leaf: s.claims[0], LeafNotAfter: s.certs[0].NotAfter, LeafCert: s.certs[0]}
	if len(s.claims) == 2 {
		p := s.claims[1]
		res.Parent = &p
	}
	for _, c := range s.certs {
		res.Serials = append(res.Serials, SerialHex(c.SerialNumber))
	}
	return res
}

// SerialHex is the contract's serial form: lower-case hex, no leading zeros.
func SerialHex(n *big.Int) string { return n.Text(16) }

// EncodeHeader encodes DER certificates as a Mandate-Delegation value: a JSON array of base64url
// strings (no padding), with no outer encoding (OVERRIDES 9c).
func EncodeHeader(ders ...[]byte) string {
	parts := make([]string, len(ders))
	for i, d := range ders {
		parts[i] = base64.RawURLEncoding.EncodeToString(d)
	}
	b, _ := json.Marshal(parts)
	return string(b)
}

// parseHeader reads the JSON array of strings; nil when it is anything else.
func parseHeader(h string) []string {
	var raw []json.RawMessage
	if err := json.Unmarshal([]byte(h), &raw); err != nil {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		var s string
		if len(r) == 0 || r[0] != '"' || json.Unmarshal(r, &s) != nil {
			return nil
		}
		out = append(out, s)
	}
	return out
}

// ---- rules ---------------------------------------------------------------------------------------

var b64url = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func r1(s *state, on bool) *reject {
	fail := &reject{"R1", Malformed}
	if on && len(s.in.Header) > MaxHeaderBytes {
		return fail
	}
	entries := parseHeader(s.in.Header)
	if entries == nil {
		return fail // not a JSON array of strings: nothing below can run
	}
	if on && (len(entries) < 2 || len(entries) > 3) {
		return fail
	}
	for _, e := range entries {
		if on && !b64url.MatchString(e) {
			return fail
		}
		der, err := base64.RawURLEncoding.DecodeString(e)
		if on && (err != nil || len(der) > MaxEntryDER) {
			return fail
		}
		if on {
			if dup, err := duplicateExtensions(der); err != nil || dup {
				return fail
			}
		}
		c, err := ParseCertificate(der)
		if err != nil || c.Version != 3 {
			if on {
				return fail
			}
			continue
		}
		s.ders = append(s.ders, der)
		s.certs = append(s.certs, c)
	}
	if len(s.certs) < 2 {
		return fail // nothing below can run without a leaf and an intermediate
	}
	if !on {
		return nil
	}
	for i := range s.ders {
		for j := i + 1; j < len(s.ders); j++ {
			if bytes.Equal(s.ders[i], s.ders[j]) {
				return fail
			}
		}
	}
	last := s.inter()
	for _, c := range s.agents() {
		if !bytes.Equal(c.RawIssuer, last.RawSubject) {
			return fail
		}
	}
	return nil
}

func r2(s *state, on bool) *reject {
	if len(s.in.Roots) == 1 {
		s.root = s.in.Roots[0]
	}
	if !on {
		return nil
	}
	fail := &reject{"R2", UntrustedPath}
	if s.root == nil {
		return fail
	}
	var inter *x509.Certificate
	for _, c := range s.in.Intermediate {
		if bytes.Equal(c.Raw, s.ders[len(s.ders)-1]) {
			inter = c
		}
	}
	if inter == nil || !inter.BasicConstraintsValid || !inter.IsCA || inter.MaxPathLen != 0 || !inter.MaxPathLenZero ||
		!bytes.Equal(inter.RawIssuer, s.root.RawSubject) || !intermediateProfile(inter) {
		return fail
	}
	for _, a := range s.agents() {
		if !bytes.Equal(a.RawIssuer, inter.RawSubject) || !a.BasicConstraintsValid || a.IsCA || !agentProfile(a) || !agentSubject(a) {
			return fail
		}
	}
	return nil
}

// kuCA is the KeyUsage value with exactly keyCertSign and cRLSign set.
var kuCA = []byte{0x03, 0x02, 0x01, 0x06}

// intermediateProfile: KeyUsage present, critical, exactly keyCertSign and cRLSign (contract
// section 2, CX-5).
func intermediateProfile(c *x509.Certificate) bool {
	for _, e := range c.Extensions {
		if e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) {
			return e.Critical && bytes.Equal(e.Value, kuCA)
		}
	}
	return false
}

// agentSubject: the subject is exactly O=Mandate, OU=agent, CN=<serial_hex>, one attribute per
// RDN, each a PrintableString or UTF8String (contract section 2, CX-5). R1 has parsed the Name.
func agentSubject(a *x509.Certificate) bool {
	want := []struct {
		oid   asn1.ObjectIdentifier
		value string
	}{{asn1.ObjectIdentifier{2, 5, 4, 10}, "Mandate"}, {asn1.ObjectIdentifier{2, 5, 4, 11}, "agent"},
		{asn1.ObjectIdentifier{2, 5, 4, 3}, SerialHex(a.SerialNumber)}}
	var name asn1.RawValue
	if rest, err := asn1.Unmarshal(a.RawSubject, &name); err != nil || len(rest) != 0 || name.Tag != asn1.TagSequence {
		return false
	}
	rest := name.Bytes
	for _, w := range want {
		var rdn, atv, val asn1.RawValue
		var oid asn1.ObjectIdentifier
		var err error
		if rest, err = asn1.Unmarshal(rest, &rdn); err != nil || rdn.Class != asn1.ClassUniversal || rdn.Tag != asn1.TagSet {
			return false
		}
		if r, err := asn1.Unmarshal(rdn.Bytes, &atv); err != nil || len(r) != 0 || atv.Tag != asn1.TagSequence {
			return false
		}
		r, err := asn1.Unmarshal(atv.Bytes, &oid)
		if err != nil || !oid.Equal(w.oid) {
			return false
		}
		if r, err = asn1.Unmarshal(r, &val); err != nil || len(r) != 0 || val.Class != asn1.ClassUniversal ||
			(val.Tag != asn1.TagPrintableString && val.Tag != asn1.TagUTF8String) || string(val.Bytes) != w.value {
			return false
		}
	}
	return len(rest) == 0
}

// kuDigitalSignature is the KeyUsage value with only digitalSignature set.
var kuDigitalSignature = []byte{0x03, 0x02, 0x07, 0x80}

// agentProfile: BasicConstraints critical; KeyUsage present, critical, digitalSignature only
// (contract section 2, CXR-15).
func agentProfile(a *x509.Certificate) bool {
	bc, ku := false, false
	for _, e := range a.Extensions {
		switch {
		case e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 19}):
			bc = e.Critical
		case e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}):
			ku = e.Critical && bytes.Equal(e.Value, kuDigitalSignature)
		}
	}
	return bc && ku
}

func r3(s *state, on bool) *reject {
	if !on {
		return nil
	}
	for _, c := range s.certs {
		if s.in.Now.Add(Leeway).Before(c.NotBefore) {
			return &reject{"R3", NotYetValid}
		}
		if s.in.Now.Add(-Leeway).After(c.NotAfter) {
			return &reject{"R3", Expired}
		}
	}
	return nil
}

func r4(s *state, on bool) *reject {
	if !on {
		return nil
	}
	fail := &reject{"R4", BadSignature}
	if s.root == nil {
		return fail
	}
	type pair struct{ cert, issuer *x509.Certificate }
	var pairs []pair
	for _, a := range s.agents() {
		pairs = append(pairs, pair{a, s.inter()})
	}
	pairs = append(pairs, pair{s.inter(), s.root})
	for _, p := range pairs {
		if p.cert.SignatureAlgorithm != x509.ECDSAWithSHA256 {
			return fail
		}
		if pub, ok := p.cert.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
			return fail
		}
		ipub, ok := p.issuer.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return fail
		}
		h := sha256.Sum256(p.cert.RawTBSCertificate)
		if !ecdsa.VerifyASN1(ipub, h[:], p.cert.Signature) {
			return fail
		}
	}
	return nil
}

var oidSAN = asn1.ObjectIdentifier{2, 5, 29, 17}

func r5(s *state, on bool) *reject {
	if !on {
		return nil
	}
	for _, a := range s.agents() {
		if _, ok := sanURI(a); !ok {
			return &reject{"R5", BadSAN}
		}
	}
	return nil
}

// sanURI returns the single SAN URI if the certificate has exactly one GeneralName and it is a
// valid SPIFFE URI. It reads the raw extension so that name types Go does not model still count.
func sanURI(c *x509.Certificate) (string, bool) {
	for _, e := range c.Extensions {
		if !e.Id.Equal(oidSAN) {
			continue
		}
		var seq asn1.RawValue
		if rest, err := asn1.Unmarshal(e.Value, &seq); err != nil || len(rest) != 0 || seq.Tag != asn1.TagSequence {
			return "", false
		}
		var names []asn1.RawValue
		for rest := seq.Bytes; len(rest) > 0; {
			var n asn1.RawValue
			var err error
			if rest, err = asn1.Unmarshal(rest, &n); err != nil {
				return "", false
			}
			names = append(names, n)
		}
		if len(names) != 1 || names[0].Class != asn1.ClassContextSpecific || names[0].Tag != 6 {
			return "", false
		}
		u := string(names[0].Bytes)
		return u, ValidSPIFFE(u)
	}
	return "", false
}

var spiffeRe = regexp.MustCompile(`^spiffe://[a-z0-9.\-]+(/[A-Za-z0-9._\-]+)+$`)

// ValidSPIFFE checks the contract's SPIFFE ID grammar (section 3).
func ValidSPIFFE(u string) bool {
	if len(u) > 2048 || !spiffeRe.MatchString(u) {
		return false
	}
	for _, seg := range strings.Split(strings.TrimPrefix(u, "spiffe://"), "/")[1:] {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

var knownCritical = []asn1.ObjectIdentifier{{2, 5, 29, 19}, {2, 5, 29, 15}, oidSAN}

func r6(s *state, on bool) *reject {
	for _, a := range s.agents() {
		var mine []x509Ext
		unknownCritical := false
		for _, e := range a.Extensions {
			switch {
			case e.Id.Equal(claimsOID):
				mine = append(mine, x509Ext{e.Critical, e.Value})
			case e.Critical && !slices.ContainsFunc(knownCritical, e.Id.Equal):
				unknownCritical = true
			}
		}
		var claims *Claims
		if len(mine) == 1 {
			var raw []byte
			if rest, err := asn1.Unmarshal(mine[0].value, &raw); err == nil && len(rest) == 0 {
				claims = ParseClaims(raw, SerialHex(a.SerialNumber))
			}
		}
		if on && (len(mine) != 1 || !mine[0].critical || claims == nil || unknownCritical) {
			return &reject{"R6", BadExtension}
		}
		if claims == nil {
			claims = &Claims{}
		}
		s.claims = append(s.claims, *claims)
	}
	return nil
}

type x509Ext struct {
	critical bool
	value    []byte
}

var paySuffix = regexp.MustCompile(`^/pay/[1-9][0-9]{0,2}$`)

func r7(s *state, on bool) *reject {
	if !on {
		return nil
	}
	fail := &reject{"R7", LineageInvalid}
	leaf := s.claims[0]
	san, _ := sanURI(s.certs[0])
	if leaf.Kind == KindRun {
		if s.parent() != nil || san != leaf.Workload+"/run/"+leaf.RunID {
			return fail
		}
		return nil
	}
	if s.parent() == nil {
		return fail
	}
	p := s.claims[1]
	psan, _ := sanURI(s.parent())
	if p.Kind != KindRun || leaf.ParentSerial != SerialHex(s.parent().SerialNumber) ||
		leaf.Workload != p.Workload || leaf.Sub != p.Sub || leaf.RunID != p.RunID ||
		psan != p.Workload+"/run/"+p.RunID || // CXR-08: OVERRIDES 9d for the parent too
		!strings.HasPrefix(san, psan) || !paySuffix.MatchString(san[len(psan):]) {
		return fail
	}
	return nil
}

func r8(s *state, on bool) *reject {
	if !on || s.parent() == nil {
		return nil
	}
	leaf, p := s.claims[0], s.claims[1]
	for _, sc := range leaf.Scopes {
		if !p.HasScope(sc) {
			return &reject{"R8", ScopeWidening}
		}
	}
	if s.certs[0].NotAfter.After(s.parent().NotAfter) {
		return &reject{"R8", TTLExceedsParent}
	}
	if leaf.MaxAmountMinor > p.MaxAmountMinor {
		return &reject{"R8", CeilingExceedsParent}
	}
	if leaf.Currency != p.Currency {
		return &reject{"R8", CurrencyMismatchParent}
	}
	return nil
}

func r9(s *state, on bool) *reject {
	if !on {
		return nil
	}
	if s.in.Now.Sub(s.in.Revocation.IssuedAt) > s.in.MaxStaleness || s.in.Revocation.IssuedAt.Sub(s.in.Now) > Leeway { // CXR-05
		return &reject{"R9", RevocationStale}
	}
	for _, c := range s.certs {
		if s.in.Revocation.Serials[SerialHex(c.SerialNumber)] {
			return &reject{"R9", Revoked}
		}
	}
	return nil
}

func r10(s *state, on bool) *reject {
	if !on {
		return nil
	}
	if s.claims[0].Workload != s.in.PeerID {
		return &reject{"R10", PeerMismatch}
	}
	if s.claims[0].Sub != s.in.TokenSub {
		return &reject{"R10", SubMismatch}
	}
	return nil
}

func r11(s *state, on bool) *reject {
	if !on {
		return nil
	}
	leaf, req := s.claims[0], s.in.Request
	if !leaf.HasScope(req.Scope) {
		return &reject{"R11", ScopeMissing}
	}
	if req.Payment == nil {
		return nil
	}
	switch {
	case leaf.Kind != KindPayment:
		return &reject{"R11", KindMismatch}
	case req.Payment.PayeeID != leaf.PayeeID:
		return &reject{"R11", PayeeMismatch}
	case req.Payment.Currency != leaf.Currency:
		return &reject{"R11", CurrencyMismatch}
	case req.Payment.AmountMinor > leaf.MaxAmountMinor:
		return &reject{"R11", AmountExceeds}
	}
	return nil
}

// ---- claims --------------------------------------------------------------------------------------

var (
	runIDRe     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	serialRe    = regexp.MustCompile(`^[1-9a-f][0-9a-f]{0,31}$`)
	currencyRe  = regexp.MustCompile(`^[A-Z]{3}$`)
	printableRe = regexp.MustCompile(`^[\x20-\x7e]+$`) // Go caps repeats at 1000; str() checks <= 2048
)

// ParseClaims parses claims strictly (contracts section 4) and returns nil if anything is off:
// wrong types, missing or extra keys for the kind, non-canonical encoding, jti not ownSerial.
func ParseClaims(raw []byte, ownSerial string) *Claims {
	r, ok := decodeCanonicalClaims(raw)
	if !ok {
		return nil
	}
	var c Claims
	if !r.readVersionAndKind(&c) || !r.readScopes(&c) || !r.hasExactlyKeysFor(&c) ||
		!r.readIdentity(&c, ownSerial) || !r.readMoney(&c) || !r.readLineage(&c) {
		return nil
	}
	return &c
}

// claimReader reads typed values out of a decoded claims object.
type claimReader map[string]any

// decodeCanonicalClaims decodes one JSON object and requires raw to be its canonical form, which
// also rejects duplicate keys, floats and whitespace.
func decodeCanonicalClaims(raw []byte) (claimReader, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || dec.More() {
		return nil, false
	}
	return m, bytes.Equal(canonical(m), raw)
}

// str returns a printable ASCII string of at most 2048 bytes.
func (r claimReader) str(key string) (string, bool) {
	v, ok := r[key].(string)
	return v, ok && len(v) <= 2048 && printableRe.MatchString(v)
}

// integer returns a JSON integer (no fraction or exponent) that fits in int64.
func (r claimReader) integer(key string) (int64, bool) {
	n, ok := r[key].(json.Number)
	if !ok || strings.ContainsAny(string(n), ".eE") {
		return 0, false
	}
	v, err := strconv.ParseInt(string(n), 10, 64)
	return v, err == nil
}

func (r claimReader) readVersionAndKind(c *Claims) bool {
	if v, ok := r.integer("v"); !ok || v != 1 {
		return false
	}
	c.V = 1
	kind, ok := r.str("kind")
	c.Kind = kind
	return ok && (kind == KindRun || kind == KindPayment)
}

// readScopes requires a non-empty, sorted list of distinct known scopes.
func (r claimReader) readScopes(c *Claims) bool {
	raw, ok := r["scopes"].([]any)
	if !ok || len(raw) == 0 {
		return false
	}
	for _, x := range raw {
		scope, ok := x.(string)
		if !ok || !slices.Contains(Scopes, scope) {
			return false
		}
		c.Scopes = append(c.Scopes, scope)
	}
	return sort.StringsAreSorted(c.Scopes) && len(slices.Compact(slices.Clone(c.Scopes))) == len(c.Scopes)
}

// hasExactlyKeysFor requires exactly the keys the kind and scopes call for. A payment certificate
// carries payments:initiate alone; a run certificate with payments:initiate carries its ceiling.
func (r claimReader) hasExactlyKeysFor(c *Claims) bool {
	money := c.HasScope(ScopePayments)
	want := []string{"v", "kind", "sub", "workload", "run_id", "scopes", "jti"}
	switch {
	case c.Kind == KindPayment:
		if len(c.Scopes) != 1 || !money {
			return false
		}
		want = append(want, "currency", "max_amount_minor", "payee_id", "parent_serial")
	case money:
		want = append(want, "currency", "max_amount_minor")
	}
	if len(r) != len(want) {
		return false
	}
	for _, k := range want {
		if _, present := r[k]; !present {
			return false
		}
	}
	return true
}

// readIdentity reads who the certificate acts for and which certificate it is.
func (r claimReader) readIdentity(c *Claims, ownSerial string) bool {
	var ok bool
	if c.Sub, ok = r.str("sub"); !ok {
		return false
	}
	if c.Workload, ok = r.str("workload"); !ok || !ValidSPIFFE(c.Workload) {
		return false
	}
	if c.RunID, ok = r.str("run_id"); !ok || !runIDRe.MatchString(c.RunID) {
		return false
	}
	c.JTI, ok = r.str("jti")
	return ok && c.JTI == ownSerial
}

// readMoney reads the currency and ceiling when present (hasExactlyKeysFor decided whether they must be).
func (r claimReader) readMoney(c *Claims) bool {
	if _, has := r["currency"]; !has {
		return true
	}
	var ok bool
	if c.Currency, ok = r.str("currency"); !ok || !currencyRe.MatchString(c.Currency) {
		return false
	}
	c.MaxAmountMinor, ok = r.integer("max_amount_minor")
	return ok && c.MaxAmountMinor >= 1 && c.MaxAmountMinor <= 1_000_000_000_000_000
}

// readLineage reads the payee and parent serial of a payment certificate.
func (r claimReader) readLineage(c *Claims) bool {
	if c.Kind != KindPayment {
		return true
	}
	var ok bool
	if c.PayeeID, ok = r.str("payee_id"); !ok {
		return false
	}
	c.ParentSerial, ok = r.str("parent_serial")
	return ok && serialRe.MatchString(c.ParentSerial)
}

// canonical encodes like Python's json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)
// for the value shapes claims use: objects, arrays, strings, integers.
func canonical(v any) []byte {
	var b bytes.Buffer
	writeCanonical(&b, v)
	return b.Bytes()
}

func writeCanonical(b *bytes.Buffer, v any) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, k)
			b.WriteByte(':')
			writeCanonical(b, x[k])
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonical(b, e)
		}
		b.WriteByte(']')
	case []string:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, e)
		}
		b.WriteByte(']')
	case string:
		writeString(b, x)
	case json.Number:
		b.WriteString(string(x))
	case int:
		b.WriteString(strconv.Itoa(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	default:
		b.WriteString("\x00unsupported") // never equal to real input, so ParseClaims rejects it
	}
}

func writeString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r > 0x7e:
			if r > 0xffff {
				r -= 0x10000
				fmt.Fprintf(b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
			} else {
				fmt.Fprintf(b, `\u%04x`, r)
			}
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}

// duplicateExtensions walks the TBSCertificate with encoding/asn1 and reports whether any
// extension OID appears twice. crypto/x509 refuses such certificates outright, so R1 checks first.
func duplicateExtensions(der []byte) (bool, error) {
	var outer asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &outer); err != nil || len(rest) != 0 || outer.Tag != asn1.TagSequence {
		return false, fmt.Errorf("certificate: %w", err)
	}
	parts, err := children(outer.Bytes)
	if err != nil || len(parts) != 3 || parts[0].Tag != asn1.TagSequence { // nothing after the signature (CX-2)
		return false, errors.New("certificate structure")
	}
	fields, err := children(parts[0].Bytes)
	if err != nil {
		return false, err
	}
	// After the SubjectPublicKeyInfo only [1] issuerUniqueID, [2] subjectUniqueID and [3] extensions
	// may follow, in that order (CX-2).
	first := 6
	if len(fields) > 0 && fields[0].Class == asn1.ClassContextSpecific && fields[0].Tag == 0 {
		first = 7
	}
	last := 0
	for _, f := range fields[min(first, len(fields)):] {
		if f.Class != asn1.ClassContextSpecific || f.Tag <= last || f.Tag > 3 || f.IsCompound != (f.Tag == 3) {
			return false, errors.New("TBSCertificate fields")
		}
		last = f.Tag
	}
	for _, f := range fields {
		if f.Class != asn1.ClassContextSpecific || f.Tag != 3 {
			continue
		}
		var exts []asn1.RawValue
		if rest, err := asn1.Unmarshal(f.Bytes, &exts); err != nil || len(rest) != 0 {
			return false, errors.New("extensions")
		}
		seen := map[string]bool{}
		for _, e := range exts {
			id, err := strictExtension(e)
			if err != nil {
				return false, err
			}
			if seen[id] {
				return true, nil
			}
			seen[id] = true
		}
	}
	return false, nil
}

// children reads the DER elements of a constructed value's contents.
func children(b []byte) ([]asn1.RawValue, error) {
	var out []asn1.RawValue
	for rest := b; len(rest) > 0; {
		var v asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// DER of the profile extensions' OIDs: BasicConstraints, KeyUsage, SubjectAltName, SKI, AKI.
var (
	derBC         = []byte{0x06, 0x03, 0x55, 0x1d, 0x13}
	derAKI        = []byte{0x06, 0x03, 0x55, 0x1d, 0x23}
	profileOIDDER = [][]byte{derBC, {0x06, 0x03, 0x55, 0x1d, 0x0f}, {0x06, 0x03, 0x55, 0x1d, 0x11},
		{0x06, 0x03, 0x55, 0x1d, 0x0e}, derAKI}
)

// strictExtension checks one raw Extension for R1 DER strictness (CXR-22) and returns its OID DER:
// no encoded DEFAULT (critical FALSE), the value is an OCTET STRING, a profile extension's value is
// exactly one DER value, and BasicConstraints neither encodes cA FALSE nor has a pathLen without cA.
func strictExtension(e asn1.RawValue) (string, error) {
	bad := errors.New("extension is not strict DER")
	id, value, ok := splitExtension(e)
	if !ok {
		return "", bad
	}
	if !slices.ContainsFunc(profileOIDDER, func(o []byte) bool { return bytes.Equal(o, id) }) {
		return string(id), nil
	}
	var inner asn1.RawValue
	if rest, err := asn1.Unmarshal(value, &inner); err != nil || len(rest) != 0 {
		return "", bad
	}
	if bytes.Equal(id, derBC) && !strictBasicConstraints(inner) {
		return "", bad
	}
	if bytes.Equal(id, derAKI) && !strictAuthorityKeyID(inner) {
		return "", bad
	}
	return string(id), nil
}

// splitExtension returns the extnID DER and the extnValue contents of an Extension SEQUENCE
// { extnID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }; critical, when encoded, must
// be TRUE (DER never encodes a DEFAULT).
func splitExtension(e asn1.RawValue) (id, value []byte, ok bool) {
	if e.Class != asn1.ClassUniversal || e.Tag != asn1.TagSequence {
		return nil, nil, false
	}
	parts, err := children(e.Bytes)
	if err != nil || len(parts) < 2 || len(parts) > 3 || parts[0].Tag != asn1.TagOID || parts[len(parts)-1].Tag != asn1.TagOctetString {
		return nil, nil, false
	}
	if len(parts) == 3 && (parts[1].Tag != asn1.TagBoolean || !bytes.Equal(parts[1].Bytes, []byte{0xff})) {
		return nil, nil, false
	}
	return parts[0].FullBytes, parts[len(parts)-1].Bytes, true
}

// strictBasicConstraints: cA, when encoded, is TRUE, and a pathLenConstraint appears only with cA.
func strictBasicConstraints(inner asn1.RawValue) bool {
	items, err := children(inner.Bytes)
	if err != nil {
		return false
	}
	ca := len(items) > 0 && items[0].Tag == asn1.TagBoolean
	if ca && !bytes.Equal(items[0].Bytes, []byte{0xff}) {
		return false
	}
	return ca || !slices.ContainsFunc(items, func(it asn1.RawValue) bool { return it.Tag == asn1.TagInteger })
}

// strictAuthorityKeyID: a SEQUENCE of [0] keyIdentifier, [1] issuer (constructed), [2] serial, in
// that order, each at most once (CX-2).
func strictAuthorityKeyID(inner asn1.RawValue) bool {
	items, err := children(inner.Bytes)
	if err != nil || inner.Tag != asn1.TagSequence {
		return false
	}
	last := -1
	for _, it := range items {
		if it.Class != asn1.ClassContextSpecific || it.Tag <= last || it.Tag > 2 || it.IsCompound != (it.Tag == 1) {
			return false
		}
		last = it.Tag
	}
	return true
}
