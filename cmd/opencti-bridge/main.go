// Command opencti-bridge pulls STIX-style indicators from the approved
// OpenCTI 'credit-application fraud' threat stream and deterministically
// generates Wazuh rule XML and an OpenAppSec policy snippet into an output
// directory for the reviewed deployment process.
//
// Failure modes: with --strict, an unreachable OpenCTI fails the run
// (non-zero exit, no output changes). Without --strict the run degrades: it
// writes a machine-readable degraded alert into the output directory, leaves
// previously generated artifacts untouched and exits zero. Both modes are
// fail-closed on missing configuration (URL, token, version, output).
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/munisp/blueeconomy-security-operations/internal/opencti"
)

func main() {
	var outputDir string
	var rulesetVersion string
	var strict bool
	flag.StringVar(&outputDir, "output", "", "output directory for generated Wazuh XML and OpenAppSec policy")
	flag.StringVar(&rulesetVersion, "ruleset-version", "", "version label for generated content, supplied by the deployment pipeline")
	flag.BoolVar(&strict, "strict", false, "fail the run when OpenCTI is unreachable instead of degrading with an alert")
	flag.Parse()
	if outputDir == "" || rulesetVersion == "" {
		fmt.Fprintln(os.Stderr, "both --output and --ruleset-version are required; no defaults are available")
		os.Exit(2)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, outputDir, rulesetVersion, strict, logger); err != nil {
		logger.Error("opencti bridge failed", "error", err.Error())
		os.Exit(1)
	}
}

func run(ctx context.Context, outputDir, rulesetVersion string, strict bool, logger *slog.Logger) error {
	client, err := opencti.ClientFromEnv()
	if err != nil {
		return err
	}
	result, err := opencti.Generate(ctx, client, opencti.GenerateConfig{
		RulesetVersion: rulesetVersion,
		OutputDir:      outputDir,
	})
	if err == nil {
		logger.Info("opencti bridge generated detection content",
			"mapped", result.Mapped, "skipped", result.Skipped,
			"wazuh", result.WazuhPath, "openappsec", result.OpenAppSecPath,
			"rulesetVersion", rulesetVersion)
		for _, skipped := range result.SkippedReasons {
			logger.Warn("indicator skipped", "indicatorId", skipped.IndicatorID, "reason", skipped.Reason)
		}
		return nil
	}

	if strict {
		return fmt.Errorf("strict mode: %w", err)
	}
	path, writeErr := opencti.WriteDegradedAlert(outputDir, err, time.Now().UTC())
	if writeErr != nil {
		return fmt.Errorf("record degraded alert: %w (original failure: %v)", writeErr, err)
	}
	logger.Warn("opencti unreachable; bridge degraded, existing artifacts left untouched",
		"error", err.Error(), "degradedAlert", path)
	return nil
}
