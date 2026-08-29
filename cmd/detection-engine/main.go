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

	"net/http"

	"github.com/munisp/blueeconomy-security-operations/internal/engine"
	"github.com/munisp/blueeconomy-security-operations/internal/kafkax"
	"github.com/munisp/blueeconomy-security-operations/internal/provenance"
	"github.com/munisp/blueeconomy-security-operations/internal/rules"
	"github.com/munisp/blueeconomy-security-operations/internal/state"
	"github.com/munisp/blueeconomy-security-operations/internal/telemetry"
)

const envPostgresDSN = "BESEC_POSTGRES_DSN"
const envWindowRetention = "BESEC_WINDOW_RETENTION"

// envHealthListenAddress optionally enables the operational HTTP listener
// (/healthz, /readyz, /metrics). Unset means the listener stays off; the
// setting is explicit because this process is a Kafka consumer, not an API.
const envHealthListenAddress = "BESEC_HEALTH_LISTEN_ADDRESS"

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
	// Fail-closed: the engine cryptographically verifies the provenance
	// signature of every consumed envelope. Without the producer public-key
	// directory (KEY_DIRECTORY_PATH) the process refuses to start.
	verifier, err := provenance.LoadDirectoryFromEnv()
	if err != nil {
		return fmt.Errorf("load provenance key directory: %w", err)
	}
	logger.Info("provenance key directory loaded", "keyIds", verifier.KeyIDs())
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

	telemetryConfig, err := telemetry.LoadConfig("blueeconomy-security-operations")
	if err != nil {
		return err
	}
	pipeline, err := telemetry.Setup(ctx, telemetryConfig)
	if err != nil {
		return fmt.Errorf("setup telemetry: %w", err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := pipeline.Shutdown(shutdownCtx); err != nil {
			logger.Error("telemetry shutdown failed", "error", err.Error())
		}
	}()
	if pipeline.Enabled() {
		logger.Info("telemetry enabled", "otlpEndpoint", telemetryConfig.Endpoint)
	} else {
		logger.Info("telemetry tracing disabled (OTEL_EXPORTER_OTLP_ENDPOINT not set); explicit no-op tracer active")
	}
	serveOperationalEndpoints(ctx, store, pipeline, logger)

	ingestCounters := &engine.IngestCounters{}
	if err := pipeline.RegisterIngestCounters(ingestCounters); err != nil {
		return fmt.Errorf("register ingest counters: %w", err)
	}
	detection := &engine.Engine{
		Detectors:  detectors,
		Correlator: correlator,
		Store:      store,
		Publisher:  publisher,
		Logger:     logger,
		Retention:  retention,
		Tracer:     pipeline.Tracer(),
		Verifier:   verifier,
		DLQTopic:   transport.DLQTopic,
		Counters:   ingestCounters,
	}
	return detection.Run(ctx, consumer)
}

// serveOperationalEndpoints starts the /healthz, /readyz and /metrics listener
// when BESEC_HEALTH_LISTEN_ADDRESS is set; /readyz fails closed (503) when the
// window-state store is unreachable. The listener never carries detection
// traffic and shuts down with the process context.
func serveOperationalEndpoints(ctx context.Context, store *state.PostgresStore, pipeline *telemetry.Telemetry, logger *slog.Logger) {
	address := os.Getenv(envHealthListenAddress)
	if address == "" {
		logger.Info("operational listener disabled (BESEC_HEALTH_LISTEN_ADDRESS not set)")
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		response.WriteHeader(http.StatusOK)
		_, _ = response.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /readyz", func(response http.ResponseWriter, request *http.Request) {
		probeCtx, cancel := context.WithTimeout(request.Context(), 2*time.Second)
		defer cancel()
		if err := store.Ping(probeCtx); err != nil {
			http.Error(response, "window state store is not reachable", http.StatusServiceUnavailable)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write([]byte(`{"status":"ready"}`))
	})
	mux.Handle("GET /metrics", pipeline.MetricsHandler())
	// The operational listener is traced/metered like every other HTTP
	// surface (route-pattern labels keep cardinality bounded).
	server := &http.Server{Addr: address, Handler: pipeline.Middleware(mux), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	go func() {
		logger.Info("operational listener starting", "address", address)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("operational listener failed", "error", err.Error())
		}
	}()
}
