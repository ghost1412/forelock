package log

import (
	"encoding/json"
	"testing"
)

// FuzzSignedCheckpoint decodes arbitrary JSON as a signed checkpoint
// (including the key binding and SLH-DSA signature) and runs both verifiers
// and the canonical-form builder on it. Nothing may panic, and nothing that
// verifies may have canonical bytes other than the seed's.
func FuzzSignedCheckpoint(f *testing.F) {
	good, pk, slhPK := goldenDual(f)
	raw, _ := json.Marshal(good)
	f.Add(raw)
	f.Add([]byte(`{"origin":"o","key_binding":{},"slh_signature":"AA=="}`))
	f.Add([]byte(`{"origin":"o","tree_size":1,"signature":"AA=="}`))
	goodCanon, _ := good.Canonical()
	f.Fuzz(func(t *testing.T, data []byte) {
		var cp SignedCheckpoint
		if json.Unmarshal(data, &cp) != nil {
			return
		}
		canon, _ := cp.Canonical()
		if cp.Verify(pk) == nil || cp.VerifySLH(slhPK) == nil {
			if string(canon) != string(goodCanon) {
				t.Fatalf("a checkpoint with unseen canonical bytes verified: %q", canon)
			}
		}
	})
}
