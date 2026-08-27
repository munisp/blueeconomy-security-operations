// Command detection-engine consumes platform event envelopes from the
// workstream Kafka topics, evaluates the detection rule set against durable
// PostgreSQL window state and republishes alerts to security.alerts.v1.
//
// The process is fully environment-configured and fails closed: without
// explicit Kafka, PostgreSQL and rule-document configuration it refuses to
// start. It contains no credentials, endpoints or synthetic data.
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

	"github.com/munisp/blueeconomy-security-operations/internal/engine"
	"github.com/munisp/blueeconomy-security-operations/internal/kafkax"
	"github.com/munisp/blueeconomy-security-operations/internal/rules"
	"github.com/munisp/blueeconomy-security-operations/internal/state"
)

const envPostgresDSN = "BESEC_POSTGRES_DSN"
const envWindowRetention = "BESEC_WINDOW_RETENTION"

func main() {
	var rulesPath string
	flag.StringVar(&rulesPath, "rules", "", "path to the approved detection rule document (YAML)")
	flag.Parse()
	if rulesPath == "" {
		fmt.Fprintln(os.Stderr, "--rules is required; no built-in rule defaults are available")
		os.Exit(2)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	if err := run(rulesPath, logger); err != nil {
		logger.Error("detection engine failed", "error", err.Error())
		os.Exit(1)
	}
}

func run(rulesPath string, logger *slog.Logger) error {
	document, err := rules.Load(rulesPath)
	if err != nil {
		return err
	}
	detectors, correlator, err := rules.BuildDetectors(document)
	if err != nil {
		return err
	}
	if correlator == nil {
		return fmt.Errorf("rule document %s must declare exactly one %s rule", rulesPath, rules.TypeCrossWorkstream)
	}

	dsn := os.Getenv(envPostgresDSN)
	if dsn == "" {
		return fmt.Errorf("%s is required; durable PostgreSQL window state is mandatory", envPostgresDSN)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store, err := state.OpenPostgres(ctx, dsn)
	if err != nil {
		return err
	}
	defer store.Close()

	transport, err := kafkax.ConfigFromEnv()
	if err != nil {
		return err
	}
	consumer, err := kafkax.NewConsumer(transport)
	if err != nil {
		return err
	}
	defer consumer.Close()
	publisher, err := kafkax.NewPublisher(transport)
	if err != nil {
		return err
	}
	defer publisher.Close()

	retention := 24 * time.Hour
	if raw := os.Getenv(envWindowRetention); raw != "" {
		parsed, parseErr := time.ParseDuration(raw)
		if parseErr != nil || parsed <= 0 {
			return fmt.Errorf("%s must be a positive Go duration", envWindowRetention)
		}
		retention = parsed
	}

	logger.Info("detection engine starting",
		"rules", len(detectors), "topics", transport.Topics,
		"alertTopic", transport.AlertTopic, "retention", retention.String())

	detection := &engine.Engine{
		Detectors:  detectors,
		Correlator: correlator,
		Store:      store,
		Publisher:  publisher,
		Logger:     logger,
		Retention:  retention,
	}
	return detection.Run(ctx, consumer)
}
