// Package state provides the durable sliding-window store the detection rules
// evaluate against. Production wiring uses only the PostgreSQL implementation;
// the in-memory implementation exists for unit tests and local rule
// development and is never selected from environment configuration.
package state

import (
	"context"
	"time"
)

// Event is one sliding-window occurrence recorded by a rule.
type Event struct {
	Rule       string // rule namespace, e.g. "bulk-pii-access"
	Key        string // aggregation key, e.g. principal ID or source IP
	Member     string // distinct member, e.g. subject ID or username
	EventID    string // originating platform event for idempotent replays
	OccurredAt time.Time
}

// Flag records that an indicator value was flagged on one workstream, feeding
// cross-workstream correlation.
type Flag struct {
	Indicator  string
	Rule       string
	Workstream string
	EventID    string
	FlaggedAt  time.Time
}

// Store is the durable window contract. Implementations must make recorded
// events visible to subsequent queries (read-your-writes) so rules see the
// event that triggered them.
type Store interface {
	// Record persists one window event. Duplicate EventID values within the
	// same rule and key are ignored so consumer replays do not double-count.
	Record(ctx context.Context, event Event) error
	// Count returns the number of recorded events for rule+key at or after
	// since.
	Count(ctx context.Context, rule, key string, since time.Time) (int, error)
	// CountDistinctMembers returns the number of distinct member values for
	// rule+key at or after since.
	CountDistinctMembers(ctx context.Context, rule, key string, since time.Time) (int, error)
	// Members returns the distinct member values for rule+key at or after
	// since, ordered deterministically.
	Members(ctx context.Context, rule, key string, since time.Time) ([]string, error)
	// RecordFlag persists a flag sighting for cross-workstream correlation.
	RecordFlag(ctx context.Context, flag Flag) error
	// FlaggedWorkstreams returns the distinct workstreams on which indicator
	// was flagged at or after since, ordered deterministically.
	FlaggedWorkstreams(ctx context.Context, indicator string, since time.Time) ([]string, error)
	// Prune removes window data older than before. Retention is enforced by
	// the engine, not by rule logic.
	Prune(ctx context.Context, before time.Time) error
	Close() error
}
