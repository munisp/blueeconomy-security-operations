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
	return engine.Message{
		Topic: message.Topic,
		Key:   string(message.Key),
		Value: message.Value,
		Raw:   message,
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
	return p.writer.WriteMessages(ctx, kafka.Message{Topic: topic, Key: []byte(key), Value: value})
}

func (p *Publisher) Close() error { return p.writer.Close() }
