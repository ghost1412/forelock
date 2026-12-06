// Package ots implements the OpenTimestamps (OTS) detached timestamp file
// format and the calendar-server protocol, as far as Forelock needs them: it
// builds a timestamp for a SHA-256 digest, submits it to calendar servers,
// parses and serializes ".ots" files, upgrades pending attestations once a
// calendar has them, and recomputes the hash path from the digest to every
// attestation.
//
// The format follows the public specification and the reference
// implementation (python-opentimestamps). The only cryptographic primitive
// used is SHA-256 from the Go standard library; operations the package does
// not implement (SHA-1, RIPEMD-160, Keccak-256, reverse) are parsed so that a
// file stays intact, but evaluating through them is reported as unsupported,
// never silently skipped.
//
// Nothing here trusts a calendar or the network: an attestation is reported
// as what it claims to be, and a Bitcoin attestation is only ever "confirmed"
// against a block header (or merkle root) that the caller supplies.
package ots

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Limits, taken from the reference implementation.
const (
	// MajorVersion is the only file format version that exists.
	MajorVersion = 1
	// MaxFileSize bounds what Parse accepts. Real proofs are a few KiB.
	MaxFileSize = 1 << 20
	// MaxDepth bounds the nesting of a timestamp tree.
	MaxDepth = 256
	// MaxMsgLen bounds the intermediate message at any point of a hash path.
	MaxMsgLen = 4096
	// MaxSteps bounds the operations at one node of a timestamp tree. Real
	// files have a handful; the duplicate check is quadratic in this number.
	MaxSteps = 1024
	// MaxPayload bounds an attestation payload.
	MaxPayload = 8192
	// MaxURILen bounds a pending-attestation calendar URI.
	MaxURILen = 1000
	// MaxResponse bounds a calendar's response body.
	MaxResponse = 10000
)

// magic is the header that starts every .ots file.
var magic = []byte("\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94")

// Magic returns a copy of the 31-byte file header.
func Magic() []byte { return bytes.Clone(magic) }

// Op is an operation tag.
type Op byte

// Operation tags.
const (
	OpSHA1      Op = 0x02
	OpRIPEMD160 Op = 0x03
	OpSHA256    Op = 0x08
	OpKeccak256 Op = 0x67
	OpAppend    Op = 0xf0
	OpPrepend   Op = 0xf1
	OpReverse   Op = 0xf2
	OpHexlify   Op = 0xf3
)

func (o Op) String() string {
	switch o {
	case OpSHA1:
		return "sha1"
	case OpRIPEMD160:
		return "ripemd160"
	case OpSHA256:
		return "sha256"
	case OpKeccak256:
		return "keccak256"
	case OpAppend:
		return "append"
	case OpPrepend:
		return "prepend"
	case OpReverse:
		return "reverse"
	case OpHexlify:
		return "hexlify"
	}
	return fmt.Sprintf("op(0x%02x)", byte(o))
}

// binary reports whether the op carries an argument.
func (o Op) binary() bool { return o == OpAppend || o == OpPrepend }

// known reports whether the tag is an operation defined by the format.
func (o Op) known() bool {
	switch o {
	case OpSHA1, OpRIPEMD160, OpSHA256, OpKeccak256, OpAppend, OpPrepend, OpReverse, OpHexlify:
		return true
	}
	return false
}

// digestLen returns the digest length of a hash op, or 0 for other ops.
func (o Op) digestLen() int {
	switch o {
	case OpSHA1, OpRIPEMD160:
		return 20
	case OpSHA256, OpKeccak256:
		return 32
	}
	return 0
}

// Attestation tags.
var (
	// TagPending marks "ask this calendar later".
	TagPending = [8]byte{0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e}
	// TagBitcoin marks a Bitcoin block header attestation.
	TagBitcoin = [8]byte{0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01}
	// TagLitecoin marks a Litecoin block header attestation (parsed, never checked).
	TagLitecoin = [8]byte{0x06, 0x86, 0x9a, 0x0d, 0x73, 0xd7, 0x1b, 0x45}
)

// maxHeight is the largest block height the format allows.
const maxHeight = 1<<32 - 1

// Kind classifies an attestation.
type Kind int

// Attestation kinds.
const (
	KindUnknown Kind = iota
	KindPending
	KindBitcoin
	KindLitecoin
)

// Attestation is a claim attached to a message in the tree. The payload of a
// known kind has been validated by the parser or constructor, so the
// accessors cannot fail.
type Attestation struct {
	Tag     [8]byte
	Payload []byte
}

// NewPending returns a pending attestation for a calendar at uri.
func NewPending(uri string) (Attestation, error) {
	if err := checkURI(uri); err != nil {
		return Attestation{}, err
	}
	var w writer
	w.varbytes([]byte(uri))
	return Attestation{Tag: TagPending, Payload: w.b}, nil
}

// NewBitcoin returns a Bitcoin block header attestation for a block height.
func NewBitcoin(height uint64) (Attestation, error) {
	if height > maxHeight {
		return Attestation{}, fmt.Errorf("block height %d out of range", height)
	}
	var w writer
	w.varuint(height)
	return Attestation{Tag: TagBitcoin, Payload: w.b}, nil
}

func checkURI(uri string) error {
	if len(uri) > MaxURILen {
		return errors.New("calendar URI too long")
	}
	for i := 0; i < len(uri); i++ {
		c := uri[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-' || c == '.' || c == '_' || c == '/' || c == ':':
		default:
			return fmt.Errorf("calendar URI contains invalid character %q", c)
		}
	}
	return nil
}

// Kind returns the attestation's kind.
func (a Attestation) Kind() Kind {
	switch a.Tag {
	case TagPending:
		return KindPending
	case TagBitcoin:
		return KindBitcoin
	case TagLitecoin:
		return KindLitecoin
	}
	return KindUnknown
}

// URI returns the calendar URI of a pending attestation ("" for other kinds).
func (a Attestation) URI() string {
	if a.Tag != TagPending {
		return ""
	}
	r := reader{b: a.Payload}
	u, err := r.varbytes(MaxURILen, 0)
	if err != nil {
		return ""
	}
	return string(u)
}

// Height returns the block height of a Bitcoin attestation (0 for other kinds).
func (a Attestation) Height() uint64 {
	if a.Tag != TagBitcoin {
		return 0
	}
	r := reader{b: a.Payload}
	h, err := r.varuint()
	if err != nil {
		return 0
	}
	return h
}

func (a Attestation) String() string {
	switch a.Kind() {
	case KindPending:
		return "pending at " + a.URI()
	case KindBitcoin:
		return fmt.Sprintf("bitcoin block %d", a.Height())
	case KindLitecoin:
		return "litecoin block header (not checked)"
	}
	return fmt.Sprintf("unknown attestation %x", a.Tag)
}

func (a Attestation) equal(b Attestation) bool {
	return a.Tag == b.Tag && bytes.Equal(a.Payload, b.Payload)
}

func (a Attestation) less(b Attestation) bool {
	if c := bytes.Compare(a.Tag[:], b.Tag[:]); c != 0 {
		return c < 0
	}
	switch a.Kind() {
	case KindPending:
		return a.URI() < b.URI()
	case KindBitcoin:
		return a.Height() < b.Height()
	}
	return bytes.Compare(a.Payload, b.Payload) < 0
}

// Step is one operation of a hash path and the timestamp that continues from
// its result.
type Step struct {
	Op   Op
	Arg  []byte // only for OpAppend and OpPrepend; never empty there
	Next *Timestamp
}

// Timestamp is a node of the tree: the attestations that apply to the node's
// message, and the operations that derive further messages from it. The
// message itself is not stored in the file; it is recomputed from the digest.
type Timestamp struct {
	Attestations []Attestation
	Steps        []Step
}

// Sort puts the tree into the canonical order the reference implementation
// writes (attestations, then operations, each sorted), recursively.
func (t *Timestamp) Sort() {
	sort.SliceStable(t.Attestations, func(i, j int) bool { return t.Attestations[i].less(t.Attestations[j]) })
	sort.SliceStable(t.Steps, func(i, j int) bool {
		a, b := t.Steps[i], t.Steps[j]
		if a.Op != b.Op {
			return a.Op < b.Op
		}
		return bytes.Compare(a.Arg, b.Arg) < 0
	})
	for _, s := range t.Steps {
		s.Next.Sort()
	}
}

// AddAttestation adds a to the node unless it is already there.
func (t *Timestamp) AddAttestation(a Attestation) {
	for _, have := range t.Attestations {
		if have.equal(a) {
			return
		}
	}
	t.Attestations = append(t.Attestations, a)
}

// Then returns the node reached from t by op (and arg), creating it if
// needed.
func (t *Timestamp) Then(op Op, arg []byte) *Timestamp {
	for _, s := range t.Steps {
		if s.Op == op && bytes.Equal(s.Arg, arg) {
			return s.Next
		}
	}
	n := &Timestamp{}
	t.Steps = append(t.Steps, Step{Op: op, Arg: bytes.Clone(arg), Next: n})
	return n
}

// Merge adds everything in o to t. Both must be nodes for the same message;
// that is the caller's responsibility (the tree does not store messages).
func (t *Timestamp) Merge(o *Timestamp) {
	for _, a := range o.Attestations {
		t.AddAttestation(Attestation{Tag: a.Tag, Payload: bytes.Clone(a.Payload)})
	}
	for _, s := range o.Steps {
		t.Then(s.Op, s.Arg).Merge(s.Next)
	}
}

func (t *Timestamp) empty() bool { return len(t.Attestations) == 0 && len(t.Steps) == 0 }

// File is a detached timestamp file: the digest of the timestamped data, the
// hash function that produced it, and the tree.
type File struct {
	HashOp    Op
	Digest    []byte
	Timestamp *Timestamp
}

// NewFile returns an empty timestamp for a SHA-256 digest.
func NewFile(digest []byte) (*File, error) {
	if len(digest) != 32 {
		return nil, fmt.Errorf("a sha256 digest is 32 bytes, got %d", len(digest))
	}
	return &File{HashOp: OpSHA256, Digest: bytes.Clone(digest), Timestamp: &Timestamp{}}, nil
}

// Clone returns a deep copy.
func (f *File) Clone() *File {
	return &File{HashOp: f.HashOp, Digest: bytes.Clone(f.Digest), Timestamp: cloneTS(f.Timestamp)}
}

func cloneTS(t *Timestamp) *Timestamp {
	n := &Timestamp{}
	for _, a := range t.Attestations {
		n.Attestations = append(n.Attestations, Attestation{Tag: a.Tag, Payload: bytes.Clone(a.Payload)})
	}
	for _, s := range t.Steps {
		n.Steps = append(n.Steps, Step{Op: s.Op, Arg: bytes.Clone(s.Arg), Next: cloneTS(s.Next)})
	}
	return n
}

// Errors.
var (
	// ErrFormat wraps every parse failure.
	ErrFormat = errors.New("not a valid OpenTimestamps file")
	// ErrDigestMismatch: the file stamps a different digest.
	ErrDigestMismatch = errors.New("the .ots file stamps a different digest")
)

func formatErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrFormat, fmt.Sprintf(format, args...))
}

// reader is a bounds-checked cursor; no method can panic on any input.
type reader struct {
	b   []byte
	pos int
}

func (r *reader) read(n int) ([]byte, error) {
	if n < 0 || n > len(r.b)-r.pos {
		return nil, formatErr("truncated input at offset %d", r.pos)
	}
	v := r.b[r.pos : r.pos+n]
	r.pos += n
	return v, nil
}

func (r *reader) byte() (byte, error) {
	v, err := r.read(1)
	if err != nil {
		return 0, err
	}
	return v[0], nil
}

// varuint reads a little-endian base-128 integer of at most 64 bits.
func (r *reader) varuint() (uint64, error) {
	var v uint64
	for shift := uint(0); ; shift += 7 {
		c, err := r.byte()
		if err != nil {
			return 0, err
		}
		if shift >= 63 && (shift > 63 || c&0x7e != 0) {
			return 0, formatErr("integer overflows 64 bits")
		}
		v |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return v, nil
		}
	}
}

func (r *reader) varbytes(max, min int) ([]byte, error) {
	n, err := r.varuint()
	if err != nil {
		return nil, err
	}
	if n > uint64(max) || n < uint64(min) {
		return nil, formatErr("length %d outside [%d, %d]", n, min, max)
	}
	return r.read(int(n))
}

type writer struct{ b []byte }

func (w *writer) varuint(v uint64) {
	for v >= 0x80 {
		w.b = append(w.b, byte(v)|0x80)
		v >>= 7
	}
	w.b = append(w.b, byte(v))
}

func (w *writer) varbytes(p []byte) {
	w.varuint(uint64(len(p)))
	w.b = append(w.b, p...)
}

// Parse decodes a .ots file. Any malformed, truncated, oversized or
// over-nested input returns an error wrapping ErrFormat; trailing bytes are
// an error too.
func Parse(data []byte) (*File, error) {
	if len(data) > MaxFileSize {
		return nil, formatErr("file larger than %d bytes", MaxFileSize)
	}
	r := &reader{b: data}
	m, err := r.read(len(magic))
	if err != nil || !bytes.Equal(m, magic) {
		return nil, formatErr("bad magic header")
	}
	v, err := r.varuint()
	if err != nil {
		return nil, err
	}
	if v != MajorVersion {
		return nil, formatErr("unsupported major version %d", v)
	}
	tag, err := r.byte()
	if err != nil {
		return nil, err
	}
	op := Op(tag)
	if op.digestLen() == 0 {
		return nil, formatErr("file hash op 0x%02x is not a hash function", tag)
	}
	digest, err := r.read(op.digestLen())
	if err != nil {
		return nil, err
	}
	ts, err := parseTimestamp(r, 0)
	if err != nil {
		return nil, err
	}
	if r.pos != len(r.b) {
		return nil, formatErr("%d trailing bytes", len(r.b)-r.pos)
	}
	return &File{HashOp: op, Digest: bytes.Clone(digest), Timestamp: ts}, nil
}

// ParseTimestamp decodes a bare timestamp tree, as a calendar returns it.
func ParseTimestamp(data []byte) (*Timestamp, error) {
	if len(data) > MaxFileSize {
		return nil, formatErr("timestamp larger than %d bytes", MaxFileSize)
	}
	r := &reader{b: data}
	ts, err := parseTimestamp(r, 0)
	if err != nil {
		return nil, err
	}
	if r.pos != len(r.b) {
		return nil, formatErr("%d trailing bytes", len(r.b)-r.pos)
	}
	return ts, nil
}

func parseTimestamp(r *reader, depth int) (*Timestamp, error) {
	if depth >= MaxDepth {
		return nil, formatErr("timestamp nested deeper than %d", MaxDepth)
	}
	t := &Timestamp{}
	for {
		tag, err := r.byte()
		if err != nil {
			return nil, err
		}
		more := tag == 0xff
		if more {
			if tag, err = r.byte(); err != nil {
				return nil, err
			}
		}
		if tag == 0x00 {
			a, err := parseAttestation(r)
			if err != nil {
				return nil, err
			}
			t.Attestations = append(t.Attestations, a)
		} else {
			op := Op(tag)
			if !op.known() {
				return nil, formatErr("unknown operation tag 0x%02x", tag)
			}
			var arg []byte
			if op.binary() {
				if arg, err = r.varbytes(MaxMsgLen, 1); err != nil {
					return nil, err
				}
				arg = bytes.Clone(arg)
			}
			if len(t.Steps) >= MaxSteps {
				return nil, formatErr("more than %d operations at one node", MaxSteps)
			}
			for _, s := range t.Steps {
				if s.Op == op && bytes.Equal(s.Arg, arg) {
					return nil, formatErr("operation %s repeated", op)
				}
			}
			next, err := parseTimestamp(r, depth+1)
			if err != nil {
				return nil, err
			}
			t.Steps = append(t.Steps, Step{Op: op, Arg: arg, Next: next})
		}
		if !more {
			return t, nil
		}
	}
}

func parseAttestation(r *reader) (Attestation, error) {
	tag, err := r.read(8)
	if err != nil {
		return Attestation{}, err
	}
	payload, err := r.varbytes(MaxPayload, 0)
	if err != nil {
		return Attestation{}, err
	}
	a := Attestation{Payload: bytes.Clone(payload)}
	copy(a.Tag[:], tag)
	pr := &reader{b: payload}
	switch a.Kind() {
	case KindPending:
		uri, err := pr.varbytes(MaxURILen, 0)
		if err != nil {
			return Attestation{}, err
		}
		if err := checkURI(string(uri)); err != nil {
			return Attestation{}, formatErr("%v", err)
		}
	case KindBitcoin, KindLitecoin:
		h, err := pr.varuint()
		if err != nil {
			return Attestation{}, err
		}
		if h > maxHeight {
			return Attestation{}, formatErr("block height %d out of range", h)
		}
	default:
		return a, nil
	}
	if pr.pos != len(payload) {
		return Attestation{}, formatErr("trailing bytes in attestation payload")
	}
	return a, nil
}

// Marshal serializes the file. Attestations are written before operations;
// call Timestamp.Sort first for the reference implementation's canonical
// order. A tree with an empty node cannot be serialized.
func (f *File) Marshal() ([]byte, error) {
	if f.HashOp.digestLen() == 0 || len(f.Digest) != f.HashOp.digestLen() {
		return nil, fmt.Errorf("ots: digest length %d does not match hash op %s", len(f.Digest), f.HashOp)
	}
	w := &writer{b: bytes.Clone(magic)}
	w.varuint(MajorVersion)
	w.b = append(w.b, byte(f.HashOp))
	w.b = append(w.b, f.Digest...)
	if err := marshalTS(w, f.Timestamp, 0); err != nil {
		return nil, err
	}
	return w.b, nil
}

// MarshalTimestamp serializes a bare tree.
func MarshalTimestamp(t *Timestamp) ([]byte, error) {
	w := &writer{}
	if err := marshalTS(w, t, 0); err != nil {
		return nil, err
	}
	return w.b, nil
}

func marshalTS(w *writer, t *Timestamp, depth int) error {
	if depth >= MaxDepth {
		return fmt.Errorf("ots: timestamp nested deeper than %d", MaxDepth)
	}
	if t == nil || t.empty() {
		return errors.New("ots: an empty timestamp cannot be serialized")
	}
	n := len(t.Attestations) + len(t.Steps)
	i := 0
	item := func() {
		i++
		if i < n {
			w.b = append(w.b, 0xff)
		}
	}
	for _, a := range t.Attestations {
		if len(a.Payload) > MaxPayload {
			return errors.New("ots: attestation payload too large")
		}
		item()
		w.b = append(w.b, 0x00)
		w.b = append(w.b, a.Tag[:]...)
		w.varbytes(a.Payload)
	}
	for _, s := range t.Steps {
		if !s.Op.known() {
			return fmt.Errorf("ots: unknown operation 0x%02x", byte(s.Op))
		}
		if s.Op.binary() != (len(s.Arg) > 0) || len(s.Arg) > MaxMsgLen {
			return fmt.Errorf("ots: bad argument for %s", s.Op)
		}
		item()
		w.b = append(w.b, byte(s.Op))
		if s.Op.binary() {
			w.varbytes(s.Arg)
		}
		if err := marshalTS(w, s.Next, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// Describe renders the tree for humans: one line per operation and
// attestation, indented by branching.
func (f *File) Describe() string {
	var sb strings.Builder
	var walk func(t *Timestamp, indent int)
	walk = func(t *Timestamp, indent int) {
		pad := strings.Repeat("  ", indent)
		for _, a := range t.Attestations {
			fmt.Fprintf(&sb, "%sattest: %s\n", pad, a)
		}
		for _, s := range t.Steps {
			if s.Op.binary() {
				fmt.Fprintf(&sb, "%s%s %x\n", pad, s.Op, s.Arg)
			} else {
				fmt.Fprintf(&sb, "%s%s\n", pad, s.Op)
			}
			walk(s.Next, indent+1)
		}
	}
	walk(f.Timestamp, 0)
	return sb.String()
}
