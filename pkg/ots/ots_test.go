package ots

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// Vectors produced by the reference implementation, python-opentimestamps
// 0.5.0 (DetachedTimestampFile.serialize and Timestamp.all_attestations), not
// by this package. See the comment above each for the tree it encodes.
const (
	// vec1: sha256(digest) tree
	//   append 00112233445566778899aabbccddeeff, sha256 = tip
	//   tip -> prepend a1a2a3a4, sha256 -> pending alice, pending bob
	//   tip -> append b1b2, sha256, prepend c1c2c3, sha256 -> bitcoin block 358391
	vec1Digest = "560fac4b4a9175a4987e7a0f1a54f1620d28fb0c65b4a281e39ba7fad7f61fbb"
	vec1OTS    = "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e892940108560fac4b4a9175a4987e7a0f1a54f1620d28fb0c65b4a281e39ba7fad7f61fbbf01000112233445566778899aabbccddeeff08fff002b1b208f103c1c2c308000588960d73d7190103f7ef15f104a1a2a3a408ff0083dfe30d2ef90c8e2e2d68747470733a2f2f616c6963652e6274632e63616c656e6461722e6f70656e74696d657374616d70732e6f72670083dfe30d2ef90c8e2c2b68747470733a2f2f626f622e6274632e63616c656e6461722e6f70656e74696d657374616d70732e6f7267"
	// Message reaching the pending leaves and the bitcoin leaf, per the reference.
	vec1PendingMsg = "5d23acb9001a41e039988f16fedc5f8b153ef8248a4de3db6a2e8e059a45fe51"
	vec1BitcoinMsg = "365f238f0a76df22a522ecb51594fbeb44b85d6cafd13ec8935763e81a6470b4"

	// vec2 exercises: pending attestation and ops on one node; bitcoin,
	// litecoin and an unknown attestation on one node; a ripemd160 branch
	// (parsed but not evaluated here); a hexlify branch; the largest height.
	vec2Digest = "8ba109a5fad2c64a24794376620d15dce726c32100664672c3d824b03a660f89"
	vec2OTS    = "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e8929401088ba109a5fad2c64a24794376620d15dce726c32100664672c3d824b03a660f89ff0083dfe30d2ef90c8e1b1a68747470733a2f2f63616c656e6461722e6578616d706c652f78ff030083dfe30d2ef90c8e121168747470733a2f2f722e6578616d706c65ff08ff000102030405060708020909ff000588960d73d7190101010006869a0d73d71b45014df0010108f3000588960d73d7190105ffffffff0f"
	vec2SHAMsg = "9ee158a239d3ed8d4d527b8747a07cebe4392c960a22697e42770dc8fb7fb72f"
	vec2HexMsg = "66636163633936616538336634356535353037313335316639373934303563346239616132623934613432613932383366316633366133656132363465326262"
)

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sum(parts ...[]byte) []byte {
	h := sha256.Sum256(bytes.Join(parts, nil))
	return h[:]
}

func TestReferenceVector1(t *testing.T) {
	raw := mustHex(t, vec1OTS)
	f, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if f.HashOp != OpSHA256 || hex.EncodeToString(f.Digest) != vec1Digest {
		t.Fatalf("header: %v %x", f.HashOp, f.Digest)
	}
	// Byte-for-byte identical re-serialization of a file the reference wrote.
	got, err := f.Marshal()
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("re-serialization differs (%v):\n%x\n%x", err, got, raw)
	}
	// The same after re-sorting into canonical order.
	f.Timestamp.Sort()
	if got, _ = f.Marshal(); !bytes.Equal(got, raw) {
		t.Fatal("Sort changed the canonical order")
	}

	leaves, problems := f.Leaves()
	if len(problems) != 0 || len(leaves) != 3 {
		t.Fatalf("leaves %d problems %v", len(leaves), problems)
	}
	var pend, btc []Leaf
	for _, l := range leaves {
		switch l.Attestation.Kind() {
		case KindPending:
			pend = append(pend, l)
		case KindBitcoin:
			btc = append(btc, l)
		}
	}
	if len(pend) != 2 || len(btc) != 1 {
		t.Fatalf("leaf kinds: %d pending, %d bitcoin", len(pend), len(btc))
	}
	for _, l := range pend {
		if hex.EncodeToString(l.Msg) != vec1PendingMsg {
			t.Errorf("pending msg %x", l.Msg)
		}
	}
	if hex.EncodeToString(btc[0].Msg) != vec1BitcoinMsg {
		t.Errorf("bitcoin msg %x", btc[0].Msg)
	}
	if u := pend[0].Attestation.URI(); u != "https://alice.btc.calendar.opentimestamps.org" {
		t.Errorf("uri %q", u)
	}
	if u := pend[1].Attestation.URI(); u != "https://bob.btc.calendar.opentimestamps.org" {
		t.Errorf("uri %q", u)
	}
	if h := btc[0].Attestation.Height(); h != 358391 {
		t.Errorf("height %d", h)
	}

	// Independent hand computation of the hash path with crypto/sha256 only.
	nonce := mustHex(t, "00112233445566778899aabbccddeeff")
	tip := sum(f.Digest, nonce)
	pendingMsg := sum(mustHex(t, "a1a2a3a4"), tip)
	btcMsg := sum(mustHex(t, "c1c2c3"), sum(tip, mustHex(t, "b1b2")))
	if !bytes.Equal(pend[0].Msg, pendingMsg) || !bytes.Equal(btc[0].Msg, btcMsg) {
		t.Fatalf("hand-computed path disagrees with Leaves")
	}
}

func TestReferenceVector2(t *testing.T) {
	raw := mustHex(t, vec2OTS)
	f, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.Marshal(); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("re-serialization differs (%v)", err)
	}
	leaves, problems := f.Leaves()
	// The ripemd160 branch is reported, not silently dropped or trusted.
	if len(problems) != 1 || !strings.Contains(problems[0].Error(), "ripemd160") {
		t.Fatalf("problems: %v", problems)
	}
	var kinds []Kind
	for _, l := range leaves {
		kinds = append(kinds, l.Attestation.Kind())
	}
	wantKinds := []Kind{KindPending, KindUnknown, KindBitcoin, KindLitecoin, KindBitcoin}
	if !reflect.DeepEqual(kinds, wantKinds) {
		t.Fatalf("kinds %v", kinds)
	}
	if hex.EncodeToString(leaves[2].Msg) != vec2SHAMsg || hex.EncodeToString(leaves[4].Msg) != vec2HexMsg {
		t.Fatalf("messages %x / %x", leaves[2].Msg, leaves[4].Msg)
	}
	if leaves[4].Attestation.Height() != 1<<32-1 {
		t.Fatal("max height")
	}
	// Independent: sha256(digest) and hexlify(sha256(digest||01)).
	if !bytes.Equal(leaves[2].Msg, sum(f.Digest)) {
		t.Fatal("hand path 1")
	}
	if string(leaves[4].Msg) != hex.EncodeToString(sum(f.Digest, []byte{1})) {
		t.Fatal("hand path 2")
	}
}

func buildTree(t testing.TB) *File {
	t.Helper()
	f, err := NewFile(sum([]byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	pa, _ := NewPending("https://a.example")
	pb, _ := NewPending("http://127.0.0.1:8080/cal")
	bc, _ := NewBitcoin(840000)
	tip := f.Timestamp.Then(OpAppend, []byte{1, 2, 3}).Then(OpSHA256, nil)
	tip.AddAttestation(pa)
	tip.Then(OpPrepend, []byte{9}).Then(OpSHA256, nil).AddAttestation(pb)
	tip.Then(OpSHA256, nil).AddAttestation(bc)
	tip.Then(OpSHA256, nil).AddAttestation(bc) // duplicate is ignored
	f.Timestamp.Sort()
	return f
}

func TestRoundTrip(t *testing.T) {
	f := buildTree(t)
	b1, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	g, err := Parse(b1)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f, g) {
		t.Fatalf("parse(marshal(f)) != f\n%s\n%s", f.Describe(), g.Describe())
	}
	b2, _ := g.Marshal()
	if !bytes.Equal(b1, b2) {
		t.Fatal("not stable")
	}
	if c := f.Clone(); !reflect.DeepEqual(c, f) {
		t.Fatal("clone differs")
	}
	// Bare tree round trip (calendar response form).
	bare, err := MarshalTimestamp(f.Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := ParseTimestamp(bare)
	if err != nil || !reflect.DeepEqual(ts, f.Timestamp) {
		t.Fatalf("bare: %v", err)
	}
}

func TestVarint(t *testing.T) {
	for _, v := range []uint64{0, 1, 127, 128, 300, 16383, 16384, 1<<32 - 1, 1 << 32, 1<<63 - 1, 1 << 63, ^uint64(0)} {
		var w writer
		w.varuint(v)
		r := reader{b: w.b}
		got, err := r.varuint()
		if err != nil || got != v || r.pos != len(w.b) {
			t.Errorf("%d: got %d err %v", v, got, err)
		}
	}
	// 11 continuation bytes and a 10th byte with excess bits overflow.
	for _, bad := range [][]byte{
		bytes.Repeat([]byte{0xff}, 11),
		append(bytes.Repeat([]byte{0xff}, 9), 0x02),
		{0x80},
	} {
		r := reader{b: bad}
		if _, err := r.varuint(); err == nil {
			t.Errorf("%x accepted", bad)
		}
	}
}

func TestParseRejects(t *testing.T) {
	good := mustHex(t, vec1OTS)
	hdr := len(magic) + 1
	withTail := func(tail ...byte) []byte {
		// magic, version 1, sha256, a zeroed digest, then the given tree bytes
		b := append(bytes.Clone(magic), 1, byte(OpSHA256))
		b = append(b, make([]byte, 32)...)
		return append(b, tail...)
	}
	deep := bytes.Repeat([]byte{byte(OpSHA256)}, MaxDepth+1)
	okDeep := bytes.Repeat([]byte{byte(OpSHA256)}, MaxDepth-1)
	pend := func(uri string) []byte {
		p := append([]byte{byte(len(uri))}, uri...)
		b := []byte{0x00}
		b = append(b, TagPending[:]...)
		b = append(b, byte(len(p)))
		return append(b, p...)
	}
	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"magic only", magic},
		{"bad magic", append([]byte{0x01}, good[1:]...)},
		{"bad version", append(append(bytes.Clone(good[:len(magic)]), 2), good[hdr:]...)},
		{"version zero", append(append(bytes.Clone(good[:len(magic)]), 0), good[hdr:]...)},
		{"non-hash file op", func() []byte { b := bytes.Clone(good); b[hdr] = byte(OpAppend); return b }()},
		{"no tree", withTail()},
		{"unknown op", withTail(0x42)},
		{"0xff then eof", withTail(0xff)},
		{"0xff 0xff", withTail(0xff, 0xff, 0x00)},
		{"append without arg", withTail(byte(OpAppend))},
		{"append empty arg", withTail(byte(OpAppend), 0x00, 0x00, 0x01)},
		{"arg longer than input", withTail(byte(OpAppend), 0x20, 1, 2)},
		{"arg over limit", withTail(byte(OpAppend), 0x81, 0x20, 0x00)}, // 4097
		{"huge length", withTail(byte(OpAppend), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01)},
		{"attestation without tag", withTail(0x00, 1, 2, 3)},
		{"attestation payload over limit", func() []byte {
			b := withTail(0x00)
			b = append(b, 1, 2, 3, 4, 5, 6, 7, 8, 0x81, 0x40) // 8193
			return b
		}()},
		{"pending bad char", withTail(pend("http://a b")...)},
		{"pending query char", withTail(pend("http://a?x")...)},
		{"pending uri overruns payload", withTail(append([]byte{0x00}, append(TagPending[:], 0x02, 0x05, 'a')...)...)},
		{"pending trailing payload bytes", withTail(append([]byte{0x00}, append(TagPending[:], 0x03, 0x01, 'a', 'z')...)...)},
		{"bitcoin height overflow", withTail(append([]byte{0x00}, append(TagBitcoin[:], 0x05, 0x80, 0x80, 0x80, 0x80, 0x10)...)...)},
		{"bitcoin trailing bytes", withTail(append([]byte{0x00}, append(TagBitcoin[:], 0x02, 0x01, 0x01)...)...)},
		{"bitcoin empty payload", withTail(append([]byte{0x00}, append(TagBitcoin[:], 0x00)...)...)},
		{"repeated op", withTail(append(append([]byte{0xff, byte(OpSHA256), 0x00}, TagBitcoin[:]...), 0x01, 0x01, byte(OpSHA256), 0x00)...)},
		{"too deep", append(withTail(deep...), 0x00)},
		{"trailing bytes", append(bytes.Clone(good), 0x00)},
		{"oversized", append(bytes.Clone(good), make([]byte, MaxFileSize)...)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, err := Parse(c.data)
			if err == nil {
				t.Fatalf("accepted: %s", f.Describe())
			}
			if !errors.Is(err, ErrFormat) {
				t.Fatalf("error does not wrap ErrFormat: %v", err)
			}
		})
	}
	// Just inside the depth limit parses (and cannot overflow the stack).
	tail := append(append([]byte{}, okDeep...), 0x00)
	tail = append(tail, TagBitcoin[:]...)
	tail = append(tail, 0x01, 0x01)
	if _, err := Parse(withTail(tail...)); err != nil {
		t.Errorf("depth %d rejected: %v", MaxDepth-1, err)
	}
}

// Every proper prefix of a valid file is a truncation and must be an error.
func TestTruncations(t *testing.T) {
	for _, v := range []string{vec1OTS, vec2OTS} {
		raw := mustHex(t, v)
		for n := 0; n < len(raw); n++ {
			if _, err := Parse(raw[:n]); err == nil {
				t.Fatalf("prefix of %d/%d bytes accepted", n, len(raw))
			}
		}
	}
}

// Flipping any single byte must never panic; if it still parses, the result
// must be self-consistent.
func TestByteFlipsNeverPanic(t *testing.T) {
	raw := mustHex(t, vec1OTS)
	for i := range raw {
		for _, x := range []byte{0x01, 0x80, 0xff} {
			m := bytes.Clone(raw)
			m[i] ^= x
			if f, err := Parse(m); err == nil {
				f.Leaves()
				f.Describe()
			}
		}
	}
}

func TestMarshalRejects(t *testing.T) {
	f, _ := NewFile(make([]byte, 32))
	if _, err := f.Marshal(); err == nil {
		t.Error("empty timestamp serialized")
	}
	f.Timestamp.Then(OpAppend, nil) // binary op without argument, and empty child
	if _, err := f.Marshal(); err == nil {
		t.Error("bad append serialized")
	}
	if _, err := NewFile(make([]byte, 31)); err == nil {
		t.Error("short digest accepted")
	}
	if _, err := NewPending("bad uri"); err == nil {
		t.Error("bad URI accepted")
	}
	if _, err := NewBitcoin(1 << 32); err == nil {
		t.Error("height out of range accepted")
	}
	g := &File{HashOp: OpSHA256, Digest: make([]byte, 20), Timestamp: &Timestamp{}}
	if _, err := g.Marshal(); err == nil {
		t.Error("digest/op mismatch serialized")
	}
}

func TestEvalLimits(t *testing.T) {
	f, _ := NewFile(make([]byte, 32))
	n := f.Timestamp
	pad := bytes.Repeat([]byte{7}, 1500)
	for i := 0; i < 4; i++ {
		n = n.Then(OpAppend, pad)
	}
	n.AddAttestation(Attestation{Tag: [8]byte{1}})
	leaves, problems := f.Leaves()
	if len(leaves) != 0 || len(problems) != 1 {
		t.Fatalf("oversized message not reported: %d leaves, %v", len(leaves), problems)
	}
}

func TestCheckDigest(t *testing.T) {
	f, _ := Parse(mustHex(t, vec1OTS))
	if err := f.CheckDigest(mustHex(t, vec1Digest)); err != nil {
		t.Fatal(err)
	}
	other := mustHex(t, vec1Digest)
	other[0] ^= 1
	if err := f.CheckDigest(other); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("got %v", err)
	}
	f.HashOp = OpSHA1
	if err := f.CheckDigest(mustHex(t, vec1Digest)); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("non-sha256 accepted: %v", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(mustHex(f, vec1OTS))
	f.Add(mustHex(f, vec2OTS))
	f.Add(Magic())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := Parse(data)
		if err != nil {
			if !errors.Is(err, ErrFormat) {
				t.Fatalf("error without ErrFormat: %v", err)
			}
			return
		}
		file.Leaves()
		file.Describe()
		// Whatever parsed must serialize and parse back to the same tree.
		out, err := file.Marshal()
		if err != nil {
			t.Fatalf("parsed file cannot be marshaled: %v", err)
		}
		again, err := Parse(out)
		if err != nil || !reflect.DeepEqual(file, again) {
			t.Fatalf("round trip changed the file: %v", err)
		}
	})
}

func FuzzParseTimestamp(f *testing.F) {
	bare, _ := MarshalTimestamp(buildTree(f).Timestamp)
	f.Add(bare)
	f.Add([]byte{0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		ts, err := ParseTimestamp(data)
		if err != nil {
			return
		}
		ts.Leaves(make([]byte, 32))
		if _, err := MarshalTimestamp(ts); err != nil {
			t.Fatalf("parsed timestamp cannot be marshaled: %v", err)
		}
	})
}
