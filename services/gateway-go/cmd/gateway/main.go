// Command gateway is the channel gateway: WhatsApp, email and human approvals.
//
//	gateway serve     run the service (default)
//	gateway migrate   apply database migrations and exit (Kubernetes pre-install Job)
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/epachayan/agentic-mandate/gateway/internal/store"
	"github.com/epachayan/agentic-mandate/libs/go/prodconfig"
	"github.com/epachayan/agentic-mandate/libs/go/telemetry"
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
		slog.Error("gateway exited", "err", err)
		os.Exit(1)
	}
}

func migrate(ctx context.Context) error {
	dsn, err := migrationDSN(os.Getenv)
	if err != nil {
		return err
	}
	st, err := store.OpenPostgres(ctx, dsn, 2)
	if err != nil {
		return err
	}
	defer st.Close()
	return st.Migrate(ctx)
}

// migrationDSN returns DATABASE_URL after the checks serve applies to it (ADR D33 R1 and R2):
// MANDATE_ENV must be known (unset means production) and, outside dev, sslmode must be
// verify-full or verify-ca.
func migrationDSN(getenv func(string) string) (string, error) {
	dsn := getenv("DATABASE_URL")
	if err := prodconfig.Migration("MANDATE_ENV", getenv("MANDATE_ENV"), "DATABASE_URL", dsn); err != nil {
		return "", err
	}
	return dsn, nil
}
