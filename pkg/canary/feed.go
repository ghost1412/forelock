package canary

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ghost1412/forelock/internal/readcap"
	"strconv"
	"strings"
	"time"

	"github.com/ghost1412/forelock/pkg/pqsig"
)

// Feed identification and signing parameters.
const (
	FeedFormat  = "forelock-canary-feed"
	FeedVersion = 1
	// FeedContext is the ML-DSA context string of feed signatures. It
	// separates them from log checkpoints and witness cosignatures even if a
	// key were reused.
	FeedContext = "forelock-canary-feed-v1"

	canonicalTag    = "forelock-canary-feed-v1"
	timestampLayout = "2006-01-02T15:04:05Z"
)

// SigningKey identifies the key that signed a feed.
type SigningKey struct {
	// Fingerprint is the lowercase hex SHA-256 of the raw public key.
	Fingerprint string `json:"fingerprint"`
	// PublicKey optionally embeds the raw key. It is a convenience only: pin
	// the key you got out of band when verifying.
	PublicKey []byte `json:"public_key,omitempty"`
}

// Feed is the signed public status feed (feed.json).
type Feed struct {
	Format      string     `json:"format"`
	Version     int        `json:"version"`
	GeneratedAt time.Time  `json:"generated_at"`
	Level       Level      `json:"level"`
	Notice      string     `json:"notice"`
	Signals     []Signal   `json:"signals"`
	SigningKey  SigningKey `json:"signing_key"`
	Signature   []byte     `json:"signature"`
}

// Canonical returns the exact bytes that are signed
// (docs/canary.md, "Feed canonical form"). Lines are `name: value`, each
// ended by a single "\n", in this order:
//
//	forelock-canary-feed-v1                    (first line: the literal tag)
//	generated_at: <UTC YYYY-MM-DDTHH:MM:SSZ>
//	level: <GREEN|WATCH|ALERT>
//	notice: <notice>
//	signals: <number of signals>
//	then, for each signal in feed order:
//	  signal: <id>
//	  title: <title>
//	  category: <category>
//	  status: <green|watch|alert>
//	  last_reviewed: <YYYY-MM-DD>
//	  needs_review: <true|false>
//	  summary: <summary>
//	  sources: <number of sources>
//	  source: <url>                            (one line per source, in order)
//
// Values contain no control characters (Validate), so a value can never
// inject a line.
func (f *Feed) Canonical() ([]byte, error) {
	if f.GeneratedAt.IsZero() || f.GeneratedAt.Nanosecond() != 0 {
		return nil, errors.New("generated_at must be set with whole-second precision")
	}
	if err := (Signals{SchemaVersion: SchemaVersion, Notice: f.Notice, Signals: f.Signals}).Validate(); err != nil {
		return nil, err
	}
	switch f.Level {
	case LevelGreen, LevelWatch, LevelAlert, LevelUnreviewed:
	default:
		return nil, fmt.Errorf("invalid level %q", f.Level)
	}
	var b strings.Builder
	line := func(name, value string) { b.WriteString(name + ": " + value + "\n") }
	b.WriteString(canonicalTag + "\n")
	line("generated_at", f.GeneratedAt.UTC().Format(timestampLayout))
	line("level", string(f.Level))
	line("notice", f.Notice)
	line("signals", strconv.Itoa(len(f.Signals)))
	for _, s := range f.Signals {
		line("signal", s.ID)
		line("title", s.Title)
		line("category", s.Category)
		line("status", string(s.Status))
		line("last_reviewed", s.LastReviewed)
		line("needs_review", strconv.FormatBool(s.NeedsReview))
		line("summary", s.Summary)
		line("sources", strconv.Itoa(len(s.Sources)))
		for _, u := range s.Sources {
			line("source", u)
		}
	}
	return []byte(b.String()), nil
}

// NewFeed builds and signs a feed from validated signals. The level is
// computed with Aggregate. It refuses signals reviewed in the future.
func NewFeed(sk *pqsig.PrivateKey, s *Signals, generatedAt time.Time, embedKey bool) (*Feed, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	generatedAt = generatedAt.UTC().Truncate(time.Second)
	for _, sg := range s.Signals {
		d, _ := time.Parse(dateLayout, sg.LastReviewed)
		if d.After(generatedAt) {
			return nil, fmt.Errorf("signal %q was last reviewed on %s, which is in the future", sg.ID, sg.LastReviewed)
		}
	}
	pk := sk.Public()
	f := &Feed{
		Format:      FeedFormat,
		Version:     FeedVersion,
		GeneratedAt: generatedAt,
		Level:       Aggregate(s.Signals),
		Notice:      s.Notice,
		Signals:     s.Signals,
		SigningKey:  SigningKey{Fingerprint: pk.Fingerprint()},
	}
	if embedKey {
		f.SigningKey.PublicKey = pk.Bytes()
	}
	msg, err := f.Canonical()
	if err != nil {
		return nil, err
	}
	if f.Signature, err = sk.Sign(msg, []byte(FeedContext)); err != nil {
		return nil, err
	}
	return f, nil
}

// Feed verification failures; test with errors.Is.
var (
	ErrFeedFormat    = errors.New("malformed canary feed")
	ErrFeedSignature = errors.New("canary feed signature is invalid")
	ErrFeedKey       = errors.New("canary feed was not signed by the trusted key")
	ErrFeedLevel     = errors.New("canary feed level does not match its signals")
	ErrFeedNoKey     = errors.New("no public key available: pass the feed's public key with --pubkey")
)

// ParseFeed decodes a feed strictly (unknown fields and trailing data are
// rejected).
func ParseFeed(data []byte) (*Feed, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f Feed
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFeedFormat, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data", ErrFeedFormat)
	}
	if f.Format != FeedFormat || f.Version != FeedVersion {
		return nil, fmt.Errorf("%w: format %q version %d", ErrFeedFormat, f.Format, f.Version)
	}
	return &f, nil
}

// MaxFeedFileSize bounds a feed file ReadFeed accepts.
const MaxFeedFileSize = 16 << 20

// ReadFeed loads a feed file.
func ReadFeed(path string) (*Feed, error) {
	data, err := readcap.File(path, MaxFeedFileSize)
	if err != nil {
		return nil, err
	}
	return ParseFeed(data)
}

// Marshal returns the indented JSON form of the feed.
func (f *Feed) Marshal() ([]byte, error) {
	out, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Verify checks the feed: its content is well-formed, the stated level is the
// one Aggregate derives from the signals, and the ML-DSA-65 signature is valid
// under trusted (if given) or else the embedded key. It reports whether the
// key was independently trusted.
func (f *Feed) Verify(trusted *pqsig.PublicKey) (keyTrusted bool, err error) {
	if f.Format != FeedFormat || f.Version != FeedVersion {
		return false, fmt.Errorf("%w: unsupported format or version", ErrFeedFormat)
	}
	if err := (Signals{SchemaVersion: SchemaVersion, Notice: f.Notice, Signals: f.Signals}).Validate(); err != nil {
		return false, fmt.Errorf("%w: %v", ErrFeedFormat, err)
	}
	claimed := strings.ToLower(f.SigningKey.Fingerprint)
	if len(f.SigningKey.PublicKey) != 0 && pqsig.Fingerprint(f.SigningKey.PublicKey) != claimed {
		return false, fmt.Errorf("%w: embedded public key does not match the stated fingerprint", ErrFeedFormat)
	}
	var pk *pqsig.PublicKey
	switch {
	case trusted != nil:
		if got := trusted.Fingerprint(); got != claimed {
			return false, fmt.Errorf("%w: feed names key %s, trusted key is %s", ErrFeedKey, claimed, got)
		}
		pk, keyTrusted = trusted, true
	case len(f.SigningKey.PublicKey) == 0:
		return false, ErrFeedNoKey
	default:
		if pk, err = pqsig.ParsePublicKey(f.SigningKey.PublicKey); err != nil {
			return false, fmt.Errorf("%w: embedded public key: %v", ErrFeedFormat, err)
		}
	}
	msg, err := f.Canonical()
	if err != nil {
		return keyTrusted, fmt.Errorf("%w: %v", ErrFeedFormat, err)
	}
	if !pk.Verify(msg, []byte(FeedContext), f.Signature) {
		return keyTrusted, ErrFeedSignature
	}
	// The signature covers the level, but a signer error (or a future change
	// in rules) must never go unnoticed: recompute and compare.
	if want := Aggregate(f.Signals); f.Level != want {
		return keyTrusted, fmt.Errorf("%w: feed says %s, signals give %s", ErrFeedLevel, f.Level, want)
	}
	return keyTrusted, nil
}
