package kafkax

import (
	"testing"
)

func TestConfigFromEnvFailsClosed(t *testing.T) {
	t.Setenv(EnvBrokers, "")
	t.Setenv(EnvTopics, "")
	t.Setenv(EnvGroupID, "")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected missing brokers to fail closed")
	}
	t.Setenv(EnvBrokers, "kafka-1.example.test:9093")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected missing topics to fail closed")
	}
	t.Setenv(EnvTopics, "ports.operations, ferries.schedules, cvff.applications")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected missing group id to fail closed")
	}
	t.Setenv(EnvGroupID, "detection-engine")
	t.Setenv(EnvDLQTopic, "")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected missing DLQ topic to fail closed")
	}
}

func TestConfigFromEnvValid(t *testing.T) {
	t.Setenv(EnvBrokers, "kafka-1.example.test:9093, kafka-2.example.test:9093")
	t.Setenv(EnvTopics, "ports.operations, cvff.applications")
	t.Setenv(EnvGroupID, "detection-engine")
	t.Setenv(EnvAlertTopic, "")
	t.Setenv(EnvDLQTopic, "security.dlq.v1")
	t.Setenv(EnvTLS, "true")
	t.Setenv(EnvSASLUser, "")
	t.Setenv(EnvSASLPass, "")
	config, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Brokers) != 2 || len(config.Topics) != 2 {
		t.Fatalf("unexpected config: %+v", config)
	}
	if config.AlertTopic != "security.alerts.v1" {
		t.Fatalf("alert topic = %q", config.AlertTopic)
	}
	if config.DLQTopic != "security.dlq.v1" {
		t.Fatalf("dlq topic = %q", config.DLQTopic)
	}
	if !config.UseTLS || config.UseSASL {
		t.Fatalf("unexpected transport flags: %+v", config)
	}
}

func TestConfigFromEnvRejectsPartialSASL(t *testing.T) {
	t.Setenv(EnvBrokers, "kafka-1.example.test:9093")
	t.Setenv(EnvTopics, "cvff.applications")
	t.Setenv(EnvGroupID, "detection-engine")
	t.Setenv(EnvDLQTopic, "security.dlq.v1")
	t.Setenv(EnvSASLUser, "engine")
	t.Setenv(EnvSASLPass, "")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected partial SASL configuration to fail closed")
	}
}
