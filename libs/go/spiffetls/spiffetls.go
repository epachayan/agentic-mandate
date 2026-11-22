// Package spiffetls provides SPIFFE mTLS for the internal listener.
//
// Two sources are supported:
//   - "workload-api": go-spiffe's X509Source over the SPIRE agent socket (production);
//   - "files": SVID + bundle PEM files kept fresh by spiffe-helper or cert-manager csi-driver-spiffe,
//     reloaded when they change. This is also how the C# and Python services consume SVIDs.
package spiffetls

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// Source supplies this workload's SVID and the trust bundle.
type Source interface {
	x509svid.Source
	x509bundle.Source
	Close() error
}

// Open returns a source for mode.
func Open(ctx context.Context, mode, socket, certFile, keyFile, bundleFile, trustDomain string) (Source, error) {
	switch mode {
	case "workload-api":
		opts := []workloadapi.X509SourceOption{}
		if socket != "" {
			opts = append(opts, workloadapi.WithClientOptions(workloadapi.WithAddr(socket)))
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return workloadapi.NewX509Source(ctx, opts...)
	case "files":
		td, err := spiffeid.TrustDomainFromString(trustDomain)
		if err != nil {
			return nil, err
		}
		fs := &fileSource{cert: certFile, key: keyFile, bundle: bundleFile, td: td, stop: make(chan struct{})}
		if err := fs.load(); err != nil {
			return nil, err
		}
		go fs.watch()
		return fs, nil
	}
	return nil, fmt.Errorf("unknown SVID source mode %q", mode)
}

// ServerConfig requires a client SVID whose ID is in allowed.
func ServerConfig(src Source, allowed []string) (*tls.Config, error) {
	ids := make([]spiffeid.ID, 0, len(allowed))
	for _, a := range allowed {
		id, err := spiffeid.FromString(a)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, errors.New("no allowed SPIFFE IDs for the internal listener")
	}
	cfg := tlsconfig.MTLSServerConfig(src, src, tlsconfig.AuthorizeOneOf(ids...))
	cfg.MinVersion = tls.VersionTLS13
	return cfg, nil
}

// ClientConfig presents this workload's SVID and accepts only a server whose SPIFFE ID is in
// allowed (the gateway fetching the revocation list from the trust authority).
func ClientConfig(src Source, allowed []string) (*tls.Config, error) {
	ids := make([]spiffeid.ID, 0, len(allowed))
	for _, a := range allowed {
		id, err := spiffeid.FromString(a)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, errors.New("no allowed server SPIFFE IDs")
	}
	cfg := tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeOneOf(ids...))
	cfg.MinVersion = tls.VersionTLS13
	return cfg, nil
}

type fileSource struct {
	cert, key, bundle string
	td                spiffeid.TrustDomain
	mu                sync.RWMutex
	svid              *x509svid.SVID
	bundles           *x509bundle.Bundle
	modTime           time.Time
	stop              chan struct{}
	once              sync.Once
}

func (f *fileSource) load() error {
	svid, err := x509svid.Load(f.cert, f.key)
	if err != nil {
		return fmt.Errorf("svid: %w", err)
	}
	b, err := x509bundle.Load(f.td, f.bundle)
	if err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	f.mu.Lock()
	f.svid, f.bundles, f.modTime = svid, b, latestMod(f.cert, f.key, f.bundle)
	f.mu.Unlock()
	return nil
}

func latestMod(paths ...string) time.Time {
	var t time.Time
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && st.ModTime().After(t) {
			t = st.ModTime()
		}
	}
	return t
}

func (f *fileSource) watch() {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-f.stop:
			return
		case <-tick.C:
			f.mu.RLock()
			prev := f.modTime
			f.mu.RUnlock()
			if latestMod(f.cert, f.key, f.bundle).After(prev) {
				if err := f.load(); err != nil {
					slog.Warn("SVID reload failed; keeping previous", "err", err) // partial write in progress
				} else {
					slog.Info("SVID reloaded")
				}
			}
		}
	}
}

func (f *fileSource) GetX509SVID() (*x509svid.SVID, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.svid, nil
}

func (f *fileSource) GetX509BundleForTrustDomain(td spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if td != f.td {
		return nil, fmt.Errorf("no bundle for trust domain %s", td)
	}
	return f.bundles, nil
}

func (f *fileSource) Close() error {
	f.once.Do(func() { close(f.stop) })
	return nil
}
