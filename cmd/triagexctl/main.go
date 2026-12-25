// Command triagexctl uploads scan reports to TriageX from CI/CD pipelines.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/synt0x-lab/triagex/internal/ctl"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err := ctl.Execute(ctx, os.Args[1:], ctl.Env{Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv})
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(ctl.ExitCode(err)) //nolint:gocritic // stop() is irrelevant once we exit.
	}
}
