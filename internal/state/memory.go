package state

import (
	"context"
	"sort"
	"sync"
	"time"
)

// MemoryStore implements Store in process memory. It exists for unit tests and
// local rule development only; production wiring (cmd/detection-engine) only
// constructs the PostgreSQL store and refuses to start without it, because
// detection state must survive restarts.
type MemoryStore struct {
	mu     sync.Mutex
	events []Event
	flags  []Flag
	seen   map[[4]string]struct{}
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{seen: make(map[[4]string]struct{})}
}

func (s *MemoryStore) Record(_ context.Context, event Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	identity := [4]string{event.Rule, event.Key, event.Member, event.EventID}
	if _, exists := s.seen[identity]; exists {
		return nil
	}
	s.seen[identity] = struct{}{}
	s.events = append(s.events, event)
	return nil
}

func (s *MemoryStore) matching(rule, key string, since time.Time) []Event {
	var matched []Event
	for _, event := range s.events {
		if event.Rule == rule && event.Key == key && !event.OccurredAt.Before(since) {
			matched = append(matched, event)
		}
	}
	return matched
}

func (s *MemoryStore) Count(_ context.Context, rule, key string, since time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.matching(rule, key, since)), nil
}

func (s *MemoryStore) CountDistinctMembers(_ context.Context, rule, key string, since time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	distinct := make(map[string]struct{})
	for _, event := range s.matching(rule, key, since) {
		distinct[event.Member] = struct{}{}
	}
	return len(distinct), nil
}

func (s *MemoryStore) Members(_ context.Context, rule, key string, since time.Time) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	distinct := make(map[string]struct{})
	for _, event := range s.matching(rule, key, since) {
		distinct[event.Member] = struct{}{}
	}
	members := make([]string, 0, len(distinct))
	for member := range distinct {
		members = append(members, member)
	}
	sort.Strings(members)
	return members, nil
}

func (s *MemoryStore) RecordFlag(_ context.Context, flag Flag) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.flags {
		if existing.Indicator == flag.Indicator && existing.Rule == flag.Rule &&
			existing.Workstream == flag.Workstream && existing.EventID == flag.EventID {
			return nil
		}
	}
	s.flags = append(s.flags, flag)
	return nil
}

func (s *MemoryStore) FlaggedWorkstreams(_ context.Context, indicator string, since time.Time) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	distinct := make(map[string]struct{})
	for _, flag := range s.flags {
		if flag.Indicator == indicator && !flag.FlaggedAt.Before(since) {
			distinct[flag.Workstream] = struct{}{}
		}
	}
	workstreams := make([]string, 0, len(distinct))
	for workstream := range distinct {
		workstreams = append(workstreams, workstream)
	}
	sort.Strings(workstreams)
	return workstreams, nil
}

func (s *MemoryStore) Prune(_ context.Context, before time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.events[:0]
	for _, event := range s.events {
		if !event.OccurredAt.Before(before) {
			kept = append(kept, event)
		}
	}
	s.events = kept
	keptFlags := s.flags[:0]
	for _, flag := range s.flags {
		if !flag.FlaggedAt.Before(before) {
			keptFlags = append(keptFlags, flag)
		}
	}
	s.flags = keptFlags
	return nil
}

func (s *MemoryStore) Close() error { return nil }
