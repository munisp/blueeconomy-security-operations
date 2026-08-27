package rules

import (
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/munisp/blueeconomy-security-operations/internal/envelope"
	"github.com/munisp/blueeconomy-security-operations/internal/state"
)

// Finding is one detector conclusion about one event.
type Finding struct {
	Rule          string
	Type          string
	Severity      string
	Indicator     string // value shared with cross-workstream correlation
	IndicatorKind string // principal | source | application | ledger
	Detail        string
}

// Detector evaluates one normalized event against durable window state.
type Detector interface {
	Rule() Rule
	Evaluate(ctx context.Context, env envelope.Envelope, obs envelope.Observation, store state.Store, now time.Time) ([]Finding, error)
}

// BuildDetectors constructs the evaluators declared by a validated document.
// Exactly one cross-workstream correlator may be declared; it is returned
// separately because the engine feeds it the findings of the other detectors.
func BuildDetectors(document Document) ([]Detector, *Correlator, error) {
	var detectors []Detector
	var correlator *Correlator
	for _, rule := range document.EnabledRules() {
		switch rule.Type {
		case TypeCVFFRoleMix:
			detectors = append(detectors, &roleMixDetector{rule: rule, critical: criticalRoleSet()})
		case TypeBulkPIIAccess:
			threshold, err := rule.IntParam("distinct_subjects")
			if err != nil {
				return nil, nil, err
			}
			detectors = append(detectors, &bulkPIIDetector{rule: rule, threshold: threshold})
		case TypeCredentialStuffing:
			failures, err := rule.IntParam("failure_threshold")
			if err != nil {
				return nil, nil, err
			}
			usernames, err := rule.IntParam("distinct_usernames")
			if err != nil {
				return nil, nil, err
			}
			detectors = append(detectors, &stuffingDetector{rule: rule, failureThreshold: failures, usernameThreshold: usernames})
		case TypeLedgerHashMismatch:
			appliesTo, err := rule.StringParams("applies_to")
			if err != nil {
				return nil, nil, err
			}
			detectors = append(detectors, &ledgerHashDetector{rule: rule, appliesTo: stringSet(appliesTo)})
		case TypeCrossWorkstream:
			if correlator != nil {
				return nil, nil, fmt.Errorf("rule document declares more than one %s rule", TypeCrossWorkstream)
			}
			minimum, err := rule.IntParam("min_workstreams")
			if err != nil {
				return nil, nil, err
			}
			if minimum < 2 {
				return nil, nil, fmt.Errorf("rule %q params.min_workstreams must be at least 2", rule.Name)
			}
			correlator = &Correlator{rule: rule, minWorkstreams: minimum}
		default:
			return nil, nil, fmt.Errorf("rule %q type %q is not implemented", rule.Name, rule.Type)
		}
	}
	return detectors, correlator, nil
}

func criticalRoleSet() map[string]struct{} {
	return stringSet(envelope.CriticalCVFFRoles())
}

func stringSet(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	return set
}

// roleMixDetector flags a principal holding two or more distinct critical CVFF
// party roles on a single credit application (separation-of-duties violation).
type roleMixDetector struct {
	rule     Rule
	critical map[string]struct{}
}

func (d *roleMixDetector) Rule() Rule { return d.rule }

func (d *roleMixDetector) Evaluate(ctx context.Context, _ envelope.Envelope, obs envelope.Observation, store state.Store, now time.Time) ([]Finding, error) {
	since := now.Add(-d.rule.Window)
	seenApplications := make(map[string]struct{})
	for _, assignment := range obs.Roles {
		if _, critical := d.critical[assignment.Role]; !critical {
			continue
		}
		member := assignment.PrincipalID + "|" + assignment.Role
		if err := store.Record(ctx, state.Event{
			Rule: d.rule.Name, Key: assignment.ApplicationID, Member: member,
			EventID: obs.EventID, OccurredAt: obs.At,
		}); err != nil {
			return nil, err
		}
		seenApplications[assignment.ApplicationID] = struct{}{}
	}

	var findings []Finding
	for applicationID := range seenApplications {
		members, err := store.Members(ctx, d.rule.Name, applicationID, since)
		if err != nil {
			return nil, err
		}
		rolesByPrincipal := make(map[string]map[string]struct{})
		for _, member := range members {
			principal, role, found := strings.Cut(member, "|")
			if !found {
				continue
			}
			if rolesByPrincipal[principal] == nil {
				rolesByPrincipal[principal] = make(map[string]struct{})
			}
			rolesByPrincipal[principal][role] = struct{}{}
		}
		for principal, roles := range rolesByPrincipal {
			if len(roles) < 2 {
				continue
			}
			held := make([]string, 0, len(roles))
			for role := range roles {
				held = append(held, role)
			}
			sort.Strings(held)
			findings = append(findings, Finding{
				Rule:          d.rule.Name,
				Type:          d.rule.Type,
				Severity:      d.rule.Severity,
				Indicator:     principal,
				IndicatorKind: "principal",
				Detail: fmt.Sprintf("principal %s holds %d distinct critical CVFF party roles (%s) on credit application %s",
					principal, len(held), strings.Join(held, ", "), applicationID),
			})
		}
	}
	return findings, nil
}

// bulkPIIDetector flags a principal reading N or more distinct data subjects'
// resources inside the sliding window.
type bulkPIIDetector struct {
	rule      Rule
	threshold int
}

func (d *bulkPIIDetector) Rule() Rule { return d.rule }

func (d *bulkPIIDetector) Evaluate(ctx context.Context, _ envelope.Envelope, obs envelope.Observation, store state.Store, now time.Time) ([]Finding, error) {
	for _, access := range obs.DataAccesses {
		if err := store.Record(ctx, state.Event{
			Rule: d.rule.Name, Key: access.PrincipalID, Member: access.SubjectID,
			EventID: obs.EventID, OccurredAt: obs.At,
		}); err != nil {
			return nil, err
		}
	}
	if len(obs.DataAccesses) == 0 {
		return nil, nil
	}
	principals := make(map[string]struct{})
	for _, access := range obs.DataAccesses {
		principals[access.PrincipalID] = struct{}{}
	}
	since := now.Add(-d.rule.Window)
	var findings []Finding
	for principal := range principals {
		count, err := store.CountDistinctMembers(ctx, d.rule.Name, principal, since)
		if err != nil {
			return nil, err
		}
		if count >= d.threshold {
			findings = append(findings, Finding{
				Rule:          d.rule.Name,
				Type:          d.rule.Type,
				Severity:      d.rule.Severity,
				Indicator:     principal,
				IndicatorKind: "principal",
				Detail: fmt.Sprintf("principal %s accessed %d distinct data subjects within %s (threshold %d)",
					principal, count, d.rule.Window, d.threshold),
			})
		}
	}
	return findings, nil
}

// stuffingDetector flags a network source producing a burst of authentication
// failures across multiple usernames inside the sliding window.
type stuffingDetector struct {
	rule              Rule
	failureThreshold  int
	usernameThreshold int
}

func (d *stuffingDetector) Rule() Rule { return d.rule }

func (d *stuffingDetector) Evaluate(ctx context.Context, _ envelope.Envelope, obs envelope.Observation, store state.Store, now time.Time) ([]Finding, error) {
	sources := make(map[string]struct{})
	for _, attempt := range obs.AuthAttempts {
		if attempt.Success || attempt.Source == "" {
			continue
		}
		if err := store.Record(ctx, state.Event{
			Rule: d.rule.Name, Key: attempt.Source, Member: attempt.Username,
			EventID: obs.EventID, OccurredAt: obs.At,
		}); err != nil {
			return nil, err
		}
		sources[attempt.Source] = struct{}{}
	}
	since := now.Add(-d.rule.Window)
	var findings []Finding
	for source := range sources {
		failures, err := store.Count(ctx, d.rule.Name, source, since)
		if err != nil {
			return nil, err
		}
		usernames, err := store.CountDistinctMembers(ctx, d.rule.Name, source, since)
		if err != nil {
			return nil, err
		}
		if failures >= d.failureThreshold && usernames >= d.usernameThreshold {
			findings = append(findings, Finding{
				Rule:          d.rule.Name,
				Type:          d.rule.Type,
				Severity:      d.rule.Severity,
				Indicator:     source,
				IndicatorKind: "source",
				Detail: fmt.Sprintf("source %s produced %d authentication failures across %d distinct usernames within %s (thresholds %d failures / %d usernames)",
					source, failures, usernames, d.rule.Window, d.failureThreshold, d.usernameThreshold),
			})
		}
	}
	return findings, nil
}

// ledgerHashDetector cross-checks provenance.ledgerCommitHash against the
// recomputed canonical bundle hash for ledger-committed event types.
type ledgerHashDetector struct {
	rule      Rule
	appliesTo map[string]struct{}
}

func (d *ledgerHashDetector) Rule() Rule { return d.rule }

func (d *ledgerHashDetector) Evaluate(_ context.Context, env envelope.Envelope, obs envelope.Observation, _ state.Store, _ time.Time) ([]Finding, error) {
	if _, applies := d.appliesTo[obs.EventType]; !applies {
		return nil, nil
	}
	committed := strings.ToLower(strings.TrimSpace(env.Provenance.LedgerCommitHash))
	fail := func(reason string) ([]Finding, error) {
		return []Finding{{
			Rule:          d.rule.Name,
			Type:          d.rule.Type,
			Severity:      d.rule.Severity,
			Indicator:     obs.EventID,
			IndicatorKind: "ledger",
			Detail:        fmt.Sprintf("event %s from producer %s: %s", obs.EventID, obs.Producer, reason),
		}}, nil
	}
	if committed == "" {
		return fail("ledger-committed event is missing provenance.ledgerCommitHash")
	}
	if decoded, err := hex.DecodeString(committed); err != nil || len(decoded) != 32 {
		return fail("provenance.ledgerCommitHash is not a SHA-256 hex digest")
	}
	actual, err := env.BundleHash()
	if err != nil {
		return nil, err
	}
	if committed != actual {
		return fail(fmt.Sprintf("ledger commit hash %s does not match recomputed bundle hash %s", committed, actual))
	}
	return nil, nil
}

// Correlator escalates when one indicator is flagged on at least
// minWorkstreams distinct workstreams inside the window.
type Correlator struct {
	rule           Rule
	minWorkstreams int
}

// NewCorrelator exposes the correlator for tests and the engine.
func NewCorrelator(rule Rule, minWorkstreams int) *Correlator {
	return &Correlator{rule: rule, minWorkstreams: minWorkstreams}
}

func (c *Correlator) Rule() Rule { return c.rule }

// Correlate records each finding's indicator sighting and returns escalation
// findings for indicators seen on enough distinct workstreams.
func (c *Correlator) Correlate(ctx context.Context, findings []Finding, workstream, eventID string, store state.Store, now time.Time) ([]Finding, error) {
	indicators := make(map[string]string) // indicator -> originating rule
	for _, finding := range findings {
		if finding.Indicator == "" {
			continue
		}
		if err := store.RecordFlag(ctx, state.Flag{
			Indicator: finding.Indicator, Rule: finding.Rule,
			Workstream: workstream, EventID: eventID, FlaggedAt: now,
		}); err != nil {
			return nil, err
		}
		indicators[finding.Indicator] = finding.Rule
	}
	since := now.Add(-c.rule.Window)
	var escalations []Finding
	for indicator, originRule := range indicators {
		workstreams, err := store.FlaggedWorkstreams(ctx, indicator, since)
		if err != nil {
			return nil, err
		}
		if len(workstreams) >= c.minWorkstreams {
			escalations = append(escalations, Finding{
				Rule:          c.rule.Name,
				Type:          c.rule.Type,
				Severity:      c.rule.Severity,
				Indicator:     indicator,
				IndicatorKind: "correlated",
				Detail: fmt.Sprintf("indicator %s was flagged on %d distinct workstreams (%s) within %s; first flagged by rule %s",
					indicator, len(workstreams), strings.Join(workstreams, ", "), c.rule.Window, originRule),
			})
		}
	}
	return escalations, nil
}
