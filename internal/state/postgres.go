package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/XSAM/otelsql"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// PostgresStore is the production durable store. Every statement is
// parameterized; no runtime value is ever interpolated into SQL text.
type PostgresStore struct {
	db *sql.DB
}

// schemaDDL creates the window tables. It is idempotent and additive only.
const schemaDDL = `
CREATE TABLE IF NOT EXISTS detection_window_events (
    id          BIGSERIAL PRIMARY KEY,
    rule        TEXT        NOT NULL,
    window_key  TEXT        NOT NULL,
    member      TEXT        NOT NULL,
    event_id    TEXT        NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    UNIQUE (rule, window_key, member, event_id)
);
CREATE INDEX IF NOT EXISTS detection_window_events_lookup
    ON detection_window_events (rule, window_key, occurred_at);

CREATE TABLE IF NOT EXISTS detection_indicator_flags (
    id          BIGSERIAL PRIMARY KEY,
    indicator   TEXT        NOT NULL,
    rule        TEXT        NOT NULL,
    workstream  TEXT        NOT NULL,
    event_id    TEXT        NOT NULL,
    flagged_at  TIMESTAMPTZ NOT NULL,
    UNIQUE (indicator, rule, workstream, event_id)
);
CREATE INDEX IF NOT EXISTS detection_indicator_flags_lookup
    ON detection_indicator_flags (indicator, flagged_at);
`

// OpenPostgres connects using the caller-supplied DSN (from the environment;
// never hardcoded), verifies connectivity and ensures the schema exists. It
// fails closed: any error means no store is returned.
func OpenPostgres(ctx context.Context, dsn string) (*PostgresStore, error) {
	if dsn == "" {
		return nil, errors.New("postgres dsn is required; the detection engine cannot run without durable window state")
	}
	// otelsql wraps the pgx stdlib driver so every query emits a child span
	// of the calling detection span. With the no-op global provider
	// (telemetry disabled) the wrapper is a pass-through; statement text is
	// recorded but parameter values never are.
	db, err := otelsql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres connection: %w", err)
	}
	db.SetMaxOpenConns(8)
	db.SetConnMaxLifetime(5 * time.Minute)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("verify postgres connectivity: %w", err)
	}
	if _, err := db.ExecContext(ctx, schemaDDL); err != nil {
		db.Close()
		return nil, fmt.Errorf("ensure detection window schema: %w", err)
	}
	return &PostgresStore{db: db}, nil
}

// Ping verifies connectivity for readiness probes.
func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *PostgresStore) Record(ctx context.Context, event Event) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO detection_window_events (rule, window_key, member, event_id, occurred_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (rule, window_key, member, event_id) DO NOTHING`,
		event.Rule, event.Key, event.Member, event.EventID, event.OccurredAt.UTC())
	if err != nil {
		return fmt.Errorf("record window event: %w", err)
	}
	return nil
}

func (s *PostgresStore) Count(ctx context.Context, rule, key string, since time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM detection_window_events
WHERE rule = $1 AND window_key = $2 AND occurred_at >= $3`,
		rule, key, since.UTC()).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count window events: %w", err)
	}
	return count, nil
}

func (s *PostgresStore) CountDistinctMembers(ctx context.Context, rule, key string, since time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
SELECT COUNT(DISTINCT member) FROM detection_window_events
WHERE rule = $1 AND window_key = $2 AND occurred_at >= $3`,
		rule, key, since.UTC()).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count distinct window members: %w", err)
	}
	return count, nil
}

func (s *PostgresStore) Members(ctx context.Context, rule, key string, since time.Time) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT DISTINCT member FROM detection_window_events
WHERE rule = $1 AND window_key = $2 AND occurred_at >= $3
ORDER BY member`,
		rule, key, since.UTC())
	if err != nil {
		return nil, fmt.Errorf("list window members: %w", err)
	}
	defer rows.Close()
	var members []string
	for rows.Next() {
		var member string
		if err := rows.Scan(&member); err != nil {
			return nil, fmt.Errorf("scan window member: %w", err)
		}
		members = append(members, member)
	}
	return members, rows.Err()
}

func (s *PostgresStore) RecordFlag(ctx context.Context, flag Flag) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO detection_indicator_flags (indicator, rule, workstream, event_id, flagged_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (indicator, rule, workstream, event_id) DO NOTHING`,
		flag.Indicator, flag.Rule, flag.Workstream, flag.EventID, flag.FlaggedAt.UTC())
	if err != nil {
		return fmt.Errorf("record indicator flag: %w", err)
	}
	return nil
}

func (s *PostgresStore) FlaggedWorkstreams(ctx context.Context, indicator string, since time.Time) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT DISTINCT workstream FROM detection_indicator_flags
WHERE indicator = $1 AND flagged_at >= $2
ORDER BY workstream`,
		indicator, since.UTC())
	if err != nil {
		return nil, fmt.Errorf("list flagged workstreams: %w", err)
	}
	defer rows.Close()
	var workstreams []string
	for rows.Next() {
		var workstream string
		if err := rows.Scan(&workstream); err != nil {
			return nil, fmt.Errorf("scan flagged workstream: %w", err)
		}
		workstreams = append(workstreams, workstream)
	}
	return workstreams, rows.Err()
}

func (s *PostgresStore) Prune(ctx context.Context, before time.Time) error {
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM detection_window_events WHERE occurred_at < $1`, before.UTC()); err != nil {
		return fmt.Errorf("prune window events: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM detection_indicator_flags WHERE flagged_at < $1`, before.UTC()); err != nil {
		return fmt.Errorf("prune indicator flags: %w", err)
	}
	return nil
}

func (s *PostgresStore) Close() error {
	return s.db.Close()
}
