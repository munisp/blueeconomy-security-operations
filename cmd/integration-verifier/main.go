package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/munisp/blueeconomy-security-operations/internal/verify"
)

func main() {
	var configPath string
	var evidencePath string
	flag.StringVar(&configPath, "config", "", "path to an authorised non-secret integration configuration file")
	flag.StringVar(&evidencePath, "evidence", "", "path for non-secret verification evidence JSON")
	flag.Parse()

	if configPath == "" || evidencePath == "" {
		fmt.Fprintln(os.Stderr, "both --config and --evidence are required; no endpoint defaults are available")
		os.Exit(2)
	}
	if err := verify.ValidateEvidencePath(configPath, evidencePath); err != nil {
		fail(err)
	}

	config, err := verify.LoadConfig(configPath)
	if err != nil {
		fail(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	evidence := verify.Run(ctx, config)
	if err := verify.WriteEvidence(evidencePath, evidence); err != nil {
		fail(err)
	}
	if !evidence.Passed {
		fail(errors.New("one or more authorised endpoint checks did not meet the configured expectation; inspect the evidence file"))
	}

	fmt.Printf("Verified %d authorised endpoint checks; evidence written to %s\n", len(evidence.Results), evidencePath)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "integration-verifier:", err)
	os.Exit(1)
}
