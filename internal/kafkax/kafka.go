// Package kafkax adapts Kafka to the engine's Consumer/Publisher interfaces.
// All connection parameters come from the environment; without explicit
// configuration the constructors fail closed and no consumer or producer is
// created.
package kafkax

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/munisp/blueeconomy-security-operations/internal/engine"
	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl/plain"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// Environment variables consumed by this package. No defaults exist for
// brokers, topics or credentials.
const (
	EnvBrokers    = "BESEC_KAFKA_BROKERS"       // comma-separated host:port list
	EnvTopics     = "BESEC_KAFKA_TOPICS"        // comma-separated topic list
	EnvGroupID    = "BESEC_KAFKA_GROUP_ID"      // consumer group
	EnvAlertTopic = "BESEC_KAFKA_ALERT_TOPIC"   // alert egress topic (default security.alerts.v1)
	EnvDLQTopic   = "BESEC_KAFKA_DLQ_TOPIC"     // dead-letter topic for malformed well-signed events (required)
	EnvSASLUser   = "BESEC_KAFKA_SASL_USERNAME" // optional SASL/PLAIN username
	EnvSASLPass   = "BESEC_KAFKA_SASL_PASSWORD" // optional SASL/PLAIN password
	EnvTLS        = "BESEC_KAFKA_TLS"           // "true" enables TLS
)

// Config is the resolved, non-secret transport configuration.
type Config struct {
	Brokers    []string
	Topics     []string
	GroupID    string
	AlertTopic string
	DLQTopic   string
	UseTLS     bool
	// UseSASL reports whether credentials were supplied. The secret values
	// never leave this package.
	UseSASL bool
}

// ConfigFromEnv resolves and validates transport configuration from the
// process environment. It fails closed when required values are absent.
func ConfigFromEnv() (Config, error) {
	brokers := splitCSV(os.Getenv(EnvBrokers))
	if len(brokers) == 0 {
		return Config{}, fmt.Errorf("%s is required; the detection engine has no broker defaults", EnvBrokers)
	}
	topics := splitCSV(os.Getenv(EnvTopics))
	if len(topics) == 0 {
		return Config{}, fmt.Errorf("%s is required; subscribe topics (ports.*, ferries.*, cvff.*) must be configured explicitly", EnvTopics)
	}
	groupID := strings.TrimSpace(os.Getenv(EnvGroupID))
	if groupID == "" {
		return Config{}, fmt.Errorf("%s is required for durable consumer offsets", EnvGroupID)
	}
	alertTopic := strings.TrimSpace(os.Getenv(EnvAlertTopic))
	if alertTopic == "" {
		alertTopic = "security.alerts.v1"
	}
	// Fail-closed: malformed-but-well-signed events must have an explicit
	// dead-letter route; without one the engine would have to drop them.
	dlqTopic := strings.TrimSpace(os.Getenv(EnvDLQTopic))
	if dlqTopic == "" {
		return Config{}, fmt.Errorf("%s is required; malformed well-signed events need an explicit dead-letter topic", EnvDLQTopic)
	}
	// Empty values are treated as unset; exactly one non-empty value is a
	// configuration error.
	username := strings.TrimSpace(os.Getenv(EnvSASLUser))
	password := os.Getenv(EnvSASLPass)
	useSASL := username != "" || password != ""
	if useSASL && (username == "" || password == "") {
		return Config{}, fmt.Errorf("%s and %s must both be set with non-empty values, or neither", EnvSASLUser, EnvSASLPass)
	}
	return Config{
		Brokers:    brokers,
		Topics:     topics,
		GroupID:    groupID,
		AlertTopic: alertTopic,
		DLQTopic:   dlqTopic,
		UseTLS:     strings.EqualFold(strings.TrimSpace(os.Getenv(EnvTLS)), "true"),
		UseSASL:    useSASL,
	}, nil
}

func splitCSV(value string) []string {
	var parts []string
	for _, item := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	return parts
}

func (c Config) dialer() (*kafka.Dialer, error) {
	dialer := &kafka.Dialer{Timeout: 10 * time.Second, DualStack: true}
	if c.UseTLS {
		dialer.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if c.UseSASL {
		dialer.SASLMechanism = plain.Mechanism{
			Username: os.Getenv(EnvSASLUser),
			Password: os.Getenv(EnvSASLPass),
		}
	}
	return dialer, nil
}

// Consumer is the Kafka-backed engine.Consumer.
type Consumer struct {
	reader *kafka.Reader
}

// NewConsumer builds the consumer from resolved configuration.
func NewConsumer(config Config) (*Consumer, error) {
	if len(config.Brokers) == 0 || len(config.Topics) == 0 || config.GroupID == "" {
		return nil, errors.New("kafka consumer requires brokers, topics and group id")
	}
	dialer, err := config.dialer()
	if err != nil {
		return nil, err
	}
	return &Consumer{reader: kafka.NewReader(kafka.ReaderConfig{
		Brokers:        config.Brokers,
		GroupID:        config.GroupID,
		GroupTopics:    config.Topics,
		Dialer:         dialer,
		MinBytes:       1,
		MaxBytes:       8 << 20,
		CommitInterval: 0, // manual, synchronous commits only
	})}, nil
}

func (c *Consumer) Fetch(ctx context.Context) (engine.Message, error) {
	message, err := c.reader.FetchMessage(ctx)
	if err != nil {
		return engine.Message{}, err
	}
	var headers map[string]string
	if len(message.Headers) > 0 {
		headers = make(map[string]string, len(message.Headers))
		for _, header := range message.Headers {
			headers[header.Key] = string(header.Value)
		}
	}
	return engine.Message{
		Topic:   message.Topic,
		Key:     string(message.Key),
		Value:   message.Value,
		Headers: headers,
		Raw:     message,
	}, nil
}

func (c *Consumer) Commit(ctx context.Context, message engine.Message) error {
	raw, ok := message.Raw.(kafka.Message)
	if !ok {
		return errors.New("message does not carry a kafka record handle; refusing to commit")
	}
	return c.reader.CommitMessages(ctx, raw)
}

func (c *Consumer) Close() error { return c.reader.Close() }

// Publisher is the Kafka-backed engine.Publisher.
type Publisher struct {
	writer *kafka.Writer
}

// NewPublisher builds the alert egress writer.
func NewPublisher(config Config) (*Publisher, error) {
	if len(config.Brokers) == 0 {
		return nil, errors.New("kafka publisher requires brokers")
	}
	dialer, err := config.dialer()
	if err != nil {
		return nil, err
	}
	transport := &kafka.Transport{TLS: dialer.TLS, SASL: dialer.SASLMechanism}
	return &Publisher{writer: &kafka.Writer{
		Addr:                   kafka.TCP(config.Brokers...),
		RequiredAcks:           kafka.RequireAll,
		Transport:              transport,
		AllowAutoTopicCreation: false,
	}}, nil
}

func (p *Publisher) Publish(ctx context.Context, topic, key string, value []byte) error {
	if strings.TrimSpace(topic) == "" {
		return errors.New("alert topic is required")
	}
	// Producer span per egress record; the W3C traceparent/baggage of the
	// active detection span is injected into the record headers so alert
	// consumers continue the trace (manual carrier: kafka-go has no
	// auto-instrumentation).
	spanCtx, span := tracer().Start(ctx, "kafka.publish "+topic,
		trace.WithSpanKind(trace.SpanKindProducer),
		trace.WithAttributes(
			attribute.String("messaging.system", "kafka"),
			attribute.String("messaging.destination.name", topic),
		))
	defer span.End()
	message := kafka.Message{Topic: topic, Key: []byte(key), Value: value}
	carrier := headerCarrier(nil)
	otel.GetTextMapPropagator().Inject(spanCtx, &carrier)
	message.Headers = carrier
	if err := p.writer.WriteMessages(ctx, message); err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "kafka publish failed")
		return err
	}
	return nil
}

// tracer resolves the global tracer: the OTLP-backed provider when telemetry
// is enabled, otherwise the no-op default, so disabled mode is unchanged.
func tracer() trace.Tracer {
	return otel.Tracer("github.com/munisp/blueeconomy-security-operations/internal/kafkax")
}

// headerCarrier adapts Kafka record headers to the OpenTelemetry text-map
// carrier.
type headerCarrier []kafka.Header

func (carrier headerCarrier) Get(key string) string {
	for _, header := range carrier {
		if header.Key == key {
			return string(header.Value)
		}
	}
	return ""
}

func (carrier *headerCarrier) Set(key, value string) {
	for index, header := range *carrier {
		if header.Key == key {
			(*carrier)[index].Value = []byte(value)
			return
		}
	}
	*carrier = append(*carrier, kafka.Header{Key: key, Value: []byte(value)})
}

func (carrier headerCarrier) Keys() []string {
	keys := make([]string, 0, len(carrier))
	for _, header := range carrier {
		keys = append(keys, header.Key)
	}
	return keys
}

func (p *Publisher) Close() error { return p.writer.Close() }
