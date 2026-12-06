// Package canary aggregates a small, human-curated list of public signals
// about whether RSA and elliptic-curve cryptography are still considered
// safe, derives one overall level from them, and signs the result as a feed
// with ML-DSA-65.
//
// The canary is observational only. It does not test, attack or factor
// anything, and it measures nothing itself: every signal is a statement
// written and reviewed by project maintainers, with links to the public
// sources they are based on. The level is informational, not a guarantee.
// See docs/canary.md.
package canary

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ghost1412/forelock/internal/readcap"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// SchemaVersion is the version of signals.json understood by this package.
const SchemaVersion = 1

// Status is the state of one signal.
type Status string

// Signal statuses.
const (
	Green Status = "green" // nothing of concern
	Watch Status = "watch" // developing, worth attention
	Alert Status = "alert" // credible evidence that a scheme is weakening
)

// Level is the overall canary level.
type Level string

// Overall levels, derived by Aggregate.
const (
	LevelGreen Level = "GREEN"
	LevelWatch Level = "WATCH"
	LevelAlert Level = "ALERT"
	// LevelUnreviewed means at least one signal has not been confirmed by a
	// maintainer, so the canary makes no assessment. It replaces GREEN, never
	// WATCH or ALERT.
	LevelUnreviewed Level = "UNREVIEWED"
)

// Limits on curated text (they keep the feed small and the canonical form
// unambiguous).
const (
	MaxSignals      = 64
	MaxSources      = 8
	maxTitle        = 120
	maxSummary      = 2000
	maxSourceLength = 300
	maxNotice       = 1000
)

// StaleAfter is how long after review a signal is flagged as stale by
// `forelock canary status` and by the dashboard. It does not change the level.
const StaleAfter = 120 * 24 * time.Hour

const dateLayout = "2006-01-02"

var (
	idRE       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	categoryRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
)

// Signal is one curated observation.
type Signal struct {
	ID string `json:"id"`
	// Title is a short headline.
	Title string `json:"title"`
	// Category groups signals, for example factoring-records,
	// quantum-hardware, standards-and-guidance or forgery-reports.
	Category string `json:"category"`
	Status   Status `json:"status"`
	// Summary is the curated statement. Keep it qualitative and verifiable.
	Summary string `json:"summary"`
	// Sources are http(s) URLs of the public material the statement rests on.
	Sources []string `json:"sources"`
	// LastReviewed is the date (YYYY-MM-DD) a maintainer last checked the
	// signal against its sources. It is empty only while NeedsReview is set,
	// meaning no maintainer has reviewed the signal yet.
	LastReviewed string `json:"last_reviewed"`
	// NeedsReview marks a signal whose wording or status a maintainer has
	// not yet confirmed at the sources.
	NeedsReview bool `json:"needs_review,omitempty"`
}

// Signals is the content of signals/signals.json.
type Signals struct {
	SchemaVersion int `json:"schema_version"`
	// Notice is shown with the feed, for example the curation disclaimer.
	Notice  string   `json:"notice"`
	Signals []Signal `json:"signals"`
}

// Validate checks everything the canonical form and the dashboard depend on.
func (s Signals) Validate() error {
	if s.SchemaVersion != SchemaVersion {
		return fmt.Errorf("signals: schema_version is %d, want %d", s.SchemaVersion, SchemaVersion)
	}
	if err := checkText("notice", s.Notice, maxNotice, true); err != nil {
		return err
	}
	if len(s.Signals) == 0 {
		return errors.New("signals: no signals (an empty canary must not read GREEN)")
	}
	if len(s.Signals) > MaxSignals {
		return fmt.Errorf("signals: %d signals, at most %d", len(s.Signals), MaxSignals)
	}
	seen := map[string]bool{}
	for i, sg := range s.Signals {
		if err := sg.Validate(); err != nil {
			return fmt.Errorf("signal %d (%q): %w", i, sg.ID, err)
		}
		if seen[sg.ID] {
			return fmt.Errorf("signal %d: duplicate id %q", i, sg.ID)
		}
		seen[sg.ID] = true
	}
	return nil
}

// Validate checks one signal.
func (sg Signal) Validate() error {
	if !idRE.MatchString(sg.ID) {
		return fmt.Errorf("invalid id %q", sg.ID)
	}
	if !categoryRE.MatchString(sg.Category) {
		return fmt.Errorf("invalid category %q", sg.Category)
	}
	switch sg.Status {
	case Green, Watch, Alert:
	default:
		return fmt.Errorf("invalid status %q (want green, watch or alert)", sg.Status)
	}
	if err := checkText("title", sg.Title, maxTitle, false); err != nil {
		return err
	}
	if err := checkText("summary", sg.Summary, maxSummary, false); err != nil {
		return err
	}
	if sg.LastReviewed == "" {
		// A draft that no maintainer has confirmed yet has no review date.
		if !sg.NeedsReview {
			return errors.New("last_reviewed is required once needs_review is cleared")
		}
	} else if _, err := time.Parse(dateLayout, sg.LastReviewed); err != nil {
		return fmt.Errorf("last_reviewed %q is not a YYYY-MM-DD date", sg.LastReviewed)
	}
	if len(sg.Sources) == 0 {
		return errors.New("a signal needs at least one source URL")
	}
	if len(sg.Sources) > MaxSources {
		return fmt.Errorf("%d sources, at most %d", len(sg.Sources), MaxSources)
	}
	for _, u := range sg.Sources {
		if err := checkText("source", u, maxSourceLength, false); err != nil {
			return err
		}
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			return fmt.Errorf("source %q must be an http(s) URL", u)
		}
		if strings.ContainsAny(u, " \t") {
			return fmt.Errorf("source %q contains whitespace", u)
		}
	}
	return nil
}

// checkText requires valid UTF-8 without control characters, so a value can
// never inject a line into the canonical form.
func checkText(what, s string, max int, emptyOK bool) error {
	if s == "" && !emptyOK {
		return fmt.Errorf("%s must not be empty", what)
	}
	if len(s) > max {
		return fmt.Errorf("%s is longer than %d bytes", what, max)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s is not valid UTF-8", what)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains a control character", what)
		}
	}
	return nil
}

// Aggregate derives the overall level from signal statuses. It is a pure
// function and the only place the rules live:
//
//   - any signal in alert makes the level ALERT;
//   - otherwise two or more signals in watch make it WATCH;
//   - otherwise, if any signal is unreviewed (needs_review set or no review
//     date), it is UNREVIEWED: a canary built on unconfirmed statements must
//     not read GREEN;
//   - otherwise it is GREEN (including exactly one signal in watch: a single
//     developing item is shown on the dashboard but does not move the level).
//
// An empty or invalid status is never treated as green: unknown statuses
// count as alert, so a malformed list cannot lower the level.
func Aggregate(signals []Signal) Level {
	watch := 0
	for _, s := range signals {
		switch s.Status {
		case Green:
		case Watch:
			watch++
		default: // alert, or anything unknown
			return LevelAlert
		}
	}
	if watch >= 2 {
		return LevelWatch
	}
	for _, s := range signals {
		if s.Unreviewed() {
			return LevelUnreviewed
		}
	}
	return LevelGreen
}

// Unreviewed reports whether no maintainer has confirmed the signal yet.
func (sg Signal) Unreviewed() bool { return sg.NeedsReview || sg.LastReviewed == "" }

// Stale returns the IDs of signals last reviewed more than StaleAfter before now.
func Stale(signals []Signal, now time.Time) []string {
	var ids []string
	for _, s := range signals {
		d, err := time.Parse(dateLayout, s.LastReviewed)
		if err != nil || now.Sub(d) > StaleAfter {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// ParseSignals decodes signals.json strictly and validates it.
func ParseSignals(data []byte) (*Signals, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var s Signals
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("signals: %w", err)
	}
	if dec.More() {
		return nil, errors.New("signals: trailing data")
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// ReadSignals loads and validates a signals.json file.
func ReadSignals(path string) (*Signals, error) {
	data, err := readcap.File(path, MaxFeedFileSize)
	if err != nil {
		return nil, err
	}
	return ParseSignals(data)
}
