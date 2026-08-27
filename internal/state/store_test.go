package state

import (
	"context"
	"testing"
	"time"
)

var base = time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)

func record(store Store, rule, key, member, eventID string, at time.Time) {
	if err := store.Record(context.Background(), Event{
		Rule: rule, Key: key, Member: member, EventID: eventID, OccurredAt: at,
	}); err != nil {
		panic(err)
	}
}

func TestMemoryStoreWindowSemantics(t *testing.T) {
	store := NewMemoryStore()
	ctx := context.Background()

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

func TestMemoryStorePrune(t *testing.T) {
	store := NewMemoryStore()
	ctx := context.Background()
	record(store, "r", "k", "a", "e1", base)
	record(store, "r", "k", "b", "e2", base.Add(48*time.Hour))
	if err := store.Prune(ctx, base.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	count, err := store.Count(ctx, "r", "k", base.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("count after prune = %d, expected 1", count)
	}
}

func TestMemoryStoreFlagCorrelation(t *testing.T) {
	store := NewMemoryStore()
	ctx := context.Background()
	flags := []Flag{
		{Indicator: "p-1", Rule: "bulk-pii-access", Workstream: "cvff", EventID: "e1", FlaggedAt: base},
		{Indicator: "p-1", Rule: "bulk-pii-access", Workstream: "cvff", EventID: "e1", FlaggedAt: base}, // replay
		{Indicator: "p-1", Rule: "credential-stuffing-signal", Workstream: "ports", EventID: "e2", FlaggedAt: base.Add(time.Minute)},
		{Indicator: "other", Rule: "bulk-pii-access", Workstream: "ferries", EventID: "e3", FlaggedAt: base},
		{Indicator: "p-1", Rule: "bulk-pii-access", Workstream: "ancient", EventID: "e0", FlaggedAt: base.Add(-time.Hour)},
	}
	for _, flag := range flags {
		if err := store.RecordFlag(ctx, flag); err != nil {
			t.Fatal(err)
		}
	}
	workstreams, err := store.FlaggedWorkstreams(ctx, "p-1", base)
	if err != nil {
		t.Fatal(err)
	}
	if len(workstreams) != 2 || workstreams[0] != "cvff" || workstreams[1] != "ports" {
		t.Fatalf("workstreams = %v, expected [cvff ports]", workstreams)
	}
	if err := store.Prune(ctx, base.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	workstreams, err = store.FlaggedWorkstreams(ctx, "p-1", base)
	if err != nil {
		t.Fatal(err)
	}
	if len(workstreams) != 0 {
		t.Fatalf("workstreams after prune = %v, expected none", workstreams)
	}
}

func TestOpenPostgresFailsClosedWithoutDSN(t *testing.T) {
	if _, err := OpenPostgres(context.Background(), ""); err == nil {
		t.Fatal("expected empty DSN to be rejected")
	}
	if _, err := OpenPostgres(context.Background(), "postgres://127.0.0.1:1/unreachable"); err == nil {
		t.Fatal("expected unreachable postgres to fail closed")
	}
}
