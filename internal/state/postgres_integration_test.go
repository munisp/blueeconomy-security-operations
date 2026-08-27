//go:build integration

package state

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestPostgresStoreWindowSemantics runs the production PostgresStore against
// a live PostgreSQL and asserts the same sliding-window, replay-dedup and
// retention semantics the in-memory store is tested against. It runs in CI
// (`.github/workflows/integration.yml`) and fails closed when
// DETECTION_TEST_DATABASE_URL is absent — under the integration tag a live
// database is mandatory, never silently skipped.
func TestPostgresStoreWindowSemantics(t *testing.T) {
	dsn := os.Getenv("DETECTION_TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("DETECTION_TEST_DATABASE_URL is required for integration tests")
	}
	ctx := context.Background()
	store, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres store: %v", err)
	}
	defer store.Close()

	// Idempotent schema: a second open must succeed against the same schema.
	probe, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("reopen postgres store: %v", err)
	}
	probe.Close()

	record(store, "r", "k", "a", "e1", base)
	record(store, "r", "k", "a", "e2", base.Add(time.Minute)) // same member, new event
	record(store, "r", "k", "b", "e3", base.Add(2*time.Minute))
	record(store, "r", "k", "b", "e3", base.Add(2*time.Minute)) // replay: deduped
	record(store, "r", "other", "c", "e4", base.Add(time.Minute))
	record(store, "r", "k", "old", "e0", base.Add(-time.Hour))

	count, err := store.Count(ctx, "r", "k", base)
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("count = %d, expected 3 (replay deduped, expired excluded)", count)
	}
	distinct, err := store.CountDistinctMembers(ctx, "r", "k", base)
	if err != nil {
		t.Fatal(err)
	}
	if distinct != 2 {
		t.Fatalf("distinct = %d, expected 2", distinct)
	}
	fullWindow, err := store.Count(ctx, "r", "k", base.Add(-2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if fullWindow != 4 {
		t.Fatalf("full-window count = %d, expected 4", fullWindow)
	}
	members, err := store.Members(ctx, "r", "k", base)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 2 || members[0] != "a" || members[1] != "b" {
		t.Fatalf("members = %v, expected [a b]", members)
	}
}

func TestPostgresStorePrune(t *testing.T) {
	dsn := os.Getenv("DETECTION_TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("DETECTION_TEST_DATABASE_URL is required for integration tests")
	}
	ctx := context.Background()
	store, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres store: %v", err)
	}
	defer store.Close()

	record(store, "prune-rule", "pk", "a", "pe1", base)
	record(store, "prune-rule", "pk", "b", "pe2", base.Add(48*time.Hour))
	if err := store.Prune(ctx, base.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	count, err := store.Count(ctx, "prune-rule", "pk", base.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("count after prune = %d, expected 1", count)
	}
}

func TestPostgresStoreFlagCorrelation(t *testing.T) {
	dsn := os.Getenv("DETECTION_TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("DETECTION_TEST_DATABASE_URL is required for integration tests")
	}
	ctx := context.Background()
	store, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres store: %v", err)
	}
	defer store.Close()

	flags := []Flag{
		{Indicator: "pg-p-1", Rule: "bulk-pii-access", Workstream: "cvff", EventID: "e1", FlaggedAt: base},
		{Indicator: "pg-p-1", Rule: "bulk-pii-access", Workstream: "cvff", EventID: "e1", FlaggedAt: base}, // replay
		{Indicator: "pg-p-1", Rule: "credential-stuffing-signal", Workstream: "ports", EventID: "e2", FlaggedAt: base.Add(time.Minute)},
		{Indicator: "pg-other", Rule: "bulk-pii-access", Workstream: "ferries", EventID: "e3", FlaggedAt: base},
		{Indicator: "pg-p-1", Rule: "bulk-pii-access", Workstream: "ancient", EventID: "e0", FlaggedAt: base.Add(-time.Hour)},
	}
	for _, flag := range flags {
		if err := store.RecordFlag(ctx, flag); err != nil {
			t.Fatal(err)
		}
	}
	workstreams, err := store.FlaggedWorkstreams(ctx, "pg-p-1", base)
	if err != nil {
		t.Fatal(err)
	}
	if len(workstreams) != 2 || workstreams[0] != "cvff" || workstreams[1] != "ports" {
		t.Fatalf("workstreams = %v, expected [cvff ports]", workstreams)
	}
	if err := store.Prune(ctx, base.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	workstreams, err = store.FlaggedWorkstreams(ctx, "pg-p-1", base)
	if err != nil {
		t.Fatal(err)
	}
	if len(workstreams) != 0 {
		t.Fatalf("workstreams after prune = %v, expected none", workstreams)
	}
}
