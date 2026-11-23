// Package prodconfig holds the start-up transport checks that the gateway and the trust authority
// apply outside dev (AGENTS.md invariant 6, ADR D33). Each check returns nil or an error that names
// the setting, so a service can join them into one start-up failure.
package prodconfig

import (
	"fmt"
	"net/url"
	"strings"
)

// Environments lists the accepted values of a service's environment setting.
var Environments = []string{"production", "staging", "dev"}

// Environment returns an error unless env is production, staging or dev (rule R1).
func Environment(name, env string) error {
	for _, e := range Environments {
		if env == e {
			return nil
		}
	}
	return fmt.Errorf("%s must be production, staging or dev, not %q", name, env)
}

// Strict reports whether env gets the production refusals: every accepted environment but dev.
func Strict(env string) bool { return env != "dev" }

// PostgresVerified returns an error unless dsn sets sslmode to verify-full or verify-ca (rule R2).
// It accepts postgres:// and postgresql:// URLs and libpq key=value strings; an absent sslmode is
// refused because libpq and pgx then default to "prefer", which falls back to plaintext.
func PostgresVerified(name, dsn string) error {
	mode, err := sslMode(dsn)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if mode != "verify-full" && mode != "verify-ca" {
		if mode == "" {
			mode = "unset"
		}
		return fmt.Errorf("%s must set sslmode=verify-full (or verify-ca), not %s", name, mode)
	}
	return nil
}

func sslMode(dsn string) (string, error) {
	dsn = strings.TrimSpace(dsn)
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return "", fmt.Errorf("not a valid URL: %w", err)
		}
		q := u.Query()["sslmode"]
		if len(q) == 0 {
			return "", nil
		}
		return q[len(q)-1], nil
	}
	pairs, err := keyValues(dsn)
	if err != nil {
		return "", err
	}
	return pairs["sslmode"], nil
}

// keyValues parses a libpq key=value connection string: values may be single-quoted, and a
// backslash escapes the next character inside quotes. A later key wins, as in libpq.
func keyValues(s string) (map[string]string, error) {
	out := map[string]string{}
	i := 0
	for {
		for i < len(s) && isSpace(s[i]) {
			i++
		}
		if i == len(s) {
			return out, nil
		}
		start := i
		for i < len(s) && s[i] != '=' && !isSpace(s[i]) {
			i++
		}
		key := s[start:i]
		for i < len(s) && isSpace(s[i]) {
			i++
		}
		if key == "" || i == len(s) || s[i] != '=' {
			return nil, fmt.Errorf("connection string: missing \"=\" after %q", key)
		}
		i++
		for i < len(s) && isSpace(s[i]) {
			i++
		}
		var b strings.Builder
		if i < len(s) && s[i] == '\'' {
			i++
			for {
				if i == len(s) {
					return nil, fmt.Errorf("connection string: unterminated quote for %q", key)
				}
				if s[i] == '\\' && i+1 < len(s) {
					b.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '\'' {
					i++
					break
				}
				b.WriteByte(s[i])
				i++
			}
		} else {
			for i < len(s) && !isSpace(s[i]) {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				b.WriteByte(s[i])
				i++
			}
		}
		out[key] = b.String()
	}
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

// NATSSecured returns an error unless every URL in the comma-separated list uses tls:// and a
// credentials file is configured (rule R3).
func NATSSecured(urlName, urls, credsName, creds string) error {
	n := 0
	for _, raw := range strings.Split(urls, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		n++
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "tls" || u.Host == "" {
			return fmt.Errorf("%s must use tls:// for every server, not %q", urlName, raw)
		}
	}
	if n == 0 {
		return fmt.Errorf("%s is required", urlName)
	}
	if strings.TrimSpace(creds) == "" {
		return fmt.Errorf("%s is required with %s", credsName, urlName)
	}
	return nil
}

// HTTPS returns an error unless raw is an absolute https:// URL with a host (rule R4).
func HTTPS(name, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("%s must be an https:// URL, not %q", name, raw)
	}
	return nil
}

// Migration checks the settings a migrate command reads before it opens Postgres (rules R1 and
// R2): envName is the service's environment variable and env its value, where an empty value
// means production, as it does when the service serves. Outside dev, dsn must verify the server
// certificate, so the migration Job cannot connect in plaintext while the pods it prepares refuse.
func Migration(envName, env, dsnName, dsn string) error {
	if env == "" {
		env = "production"
	}
	if err := Environment(envName, env); err != nil {
		return err
	}
	if dsn == "" {
		return fmt.Errorf("%s is required", dsnName)
	}
	if Strict(env) {
		if err := PostgresVerified(dsnName, dsn); err != nil {
			return fmt.Errorf("%w (refused in %s)", err, env)
		}
	}
	return nil
}
