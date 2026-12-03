package proof

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghost1412/forelock/internal/testutil"
	"github.com/ghost1412/forelock/pkg/log"
)

// TestRebaseVersions builds a log that is upgraded to dual signing in the
// middle (so it signs dual checkpoints for real) and checks how a bundle's
// version follows the checkpoint it is re-based onto.
func TestRebaseVersions(t *testing.T) {
	testutil.SkipUnderRace(t, "creates and upgrades a log, signing dual checkpoints")
	dir := filepath.Join(t.TempDir(), "log")
	pk, err := log.Init(dir, "rebase-test")
	if err != nil {
		t.Fatal(err)
	}
	l, err := log.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	se := fileEntry("before the upgrade")
	sres, err := l.Append([]log.Entry{se})
	if err != nil {
		t.Fatal(err)
	}
	single, err := New(se, sres, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	slh, err := log.Upgrade(dir)
	if err != nil {
		t.Fatal(err)
	}
	if l, err = log.Open(dir); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var es []log.Entry
	for i := 0; i < 2; i++ {
		es = append(es, fileEntry(strings.Repeat("e", i+1)))
	}
	res, err := l.Append(es)
	if err != nil {
		t.Fatal(err)
	}
	both := Options{TrustedKey: pk, TrustedSLHKey: slh, RequireBoth: true}

	// New() on the dual result gives a version 3 bundle that verifies.
	d, err := New(es[1], res, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	if d.Version != Version3 {
		t.Fatalf("version %d", d.Version)
	}
	if _, err := Verify(d, expectFor(es[1]), both); err != nil {
		t.Fatal(err)
	}
	// Re-basing the dual bundle onto the same checkpoint keeps it valid, and
	// the embedded SLH key follows the embedded ML-DSA key.
	d.Rebase(res.Checkpoint, res.Receipts[1].InclusionProof, res.SLHPublicKey)
	if _, err := Verify(d, expectFor(es[1]), both); err != nil {
		t.Fatal(err)
	}
	e, _ := New(es[1], res, 1, false)
	e.Rebase(res.Checkpoint, res.Receipts[1].InclusionProof, res.SLHPublicKey)
	if len(e.SLHLogKey.PublicKey) != 0 {
		t.Error("SLH key embedded although the bundle embeds no key")
	}

	// A single-signed bundle re-based onto a dual checkpoint becomes version 3
	// (this happens when a log is upgraded while witnesses collect
	// cosignatures); with a foreign inclusion proof it must not verify.
	if single.Version != Version1 {
		t.Fatalf("pre-upgrade bundle is version %d", single.Version)
	}
	r := *single
	r.Rebase(res.Checkpoint, res.Receipts[0].InclusionProof, res.SLHPublicKey)
	if r.Version != Version3 || r.SLHLogKey == nil {
		t.Fatalf("rebased bundle %+v", r)
	}
	if _, err := Verify(&r, expectFor(se), both); err == nil {
		t.Error("rebase with a foreign inclusion proof verified")
	}
	// The pre-upgrade proof itself is untouched: valid, single-signed, and
	// refused only under RequireBoth.
	if res, err := Verify(single, expectFor(se), Options{TrustedKey: pk, TrustedSLHKey: slh}); err != nil || res.Dual {
		t.Errorf("pre-upgrade proof: %+v %v", res, err)
	}
	if _, err := Verify(single, expectFor(se), both); err == nil {
		t.Error("pre-upgrade proof passed RequireBoth")
	}
	// Back onto a single-signed checkpoint: the version follows the checkpoint.
	g := *single
	g.Rebase(single.Checkpoint, single.InclusionProof, nil)
	if g.Version != Version1 || g.SLHLogKey != nil {
		t.Errorf("rebased onto single: %+v", g)
	}
}
