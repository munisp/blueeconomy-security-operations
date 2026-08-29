package kafkax

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// TestHeaderCarrierPropagationRoundTrip proves the manual kafka-go carrier:
// context injected on produce (Publisher.Publish path) re-emerges from the
// header map the consumer builds (Consumer.Fetch path), continuing the trace
// and the tenant baggage across the async boundary.
func TestHeaderCarrierPropagationRoundTrip(t *testing.T) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	provider := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	ctx, span := provider.Tracer("carrier-test").Start(context.Background(), "detection-engine.process_event")
	defer span.End()
	bag, err := baggage.Parse("tenant.id=tenant-niwa,agency=NIWA")
	if err != nil {
		t.Fatalf("parse baggage: %v", err)
	}
	ctx = baggage.ContextWithBaggage(ctx, bag)

	// Produce side: inject into kafka record headers.
	carrier := headerCarrier(nil)
	otel.GetTextMapPropagator().Inject(ctx, &carrier)
	if len(carrier) == 0 {
		t.Fatal("injection must write trace headers")
	}

	// Consume side: Consumer.Fetch converts record headers to a map and the
	// engine extracts with a MapCarrier.
	headers := make(map[string]string, len(carrier))
	for _, header := range carrier {
		headers[header.Key] = string(header.Value)
	}
	extracted := otel.GetTextMapPropagator().Extract(context.Background(), propagation.MapCarrier(headers))
	remote := trace.SpanContextFromContext(extracted)
	if !remote.IsValid() || !remote.IsRemote() {
		t.Fatalf("extracted context must carry a valid remote span context, got %v", remote)
	}
	if remote.TraceID() != span.SpanContext().TraceID() || remote.SpanID() != span.SpanContext().SpanID() {
		t.Fatalf("round trip must preserve trace/span identity, got %v want %v", remote, span.SpanContext())
	}
	if value := baggage.FromContext(extracted).Member("tenant.id").Value(); value != "tenant-niwa" {
		t.Fatalf("tenant.id baggage must survive the round trip, got %q", value)
	}
	if value := baggage.FromContext(extracted).Member("agency").Value(); value != "NIWA" {
		t.Fatalf("agency baggage must survive the round trip, got %q", value)
	}
}
