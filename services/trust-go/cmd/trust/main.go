// Command trust is the trust authority: agent certificates, revocation and audit.
//
//	trust serve     run the service (default)
//	trust migrate   apply database migrations and exit (Kubernetes pre-install Job)
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/epachayan/agentic-mandate/libs/go/telemetry"
	"github.com/epachayan/agentic-mandate/trust/internal/store"
)

var version = "dev"

func main() {
	slog.SetDefault(telemetry.Logger(slog.LevelInfo))
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	switch cmd {
	case "serve":
		err = serve(ctx)
	case "migrate":
		err = migrate(ctx)
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		slog.Error("trust authority exited", "err", err)
		os.Exit(1)
	}
}

func migrate(ctx context.Context) error {
	dsn := os.Getenv("DATABASE_URL")
	if f := os.Getenv("DATABASE_URL_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		dsn = string(b)
	}
	if dsn == "" {
		return errors.New("DATABASE_URL is required")
	}
	st, err := store.OpenPostgres(ctx, dsn, 2)
	if err != nil {
		return err
	}
	defer st.Close()
	return st.Migrate(ctx)
}
