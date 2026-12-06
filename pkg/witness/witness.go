package witness

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ghost1412/forelock/internal/dirlock"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/pqsig"
)

// Files that make up a witness directory.
const (
	FileConfig = "witness.json" // version and optional pinned origin
	FileKey    = "witness.key"  // private signing key (mode 0600)
	FilePub    = "witness.pub"  // public key to publish
	FileLogKey = "log.pub"      // the one log key this witness follows
	FileState  = "state.json"   // latest cosigned checkpoint and its cosignature
)

const formatVersion = 1

// DefaultMaxSkew is how far ahead of the witness's own clock a checkpoint
// timestamp may be before the witness refuses it.
const DefaultMaxSkew = 10 * time.Minute

// Refusals. Errors returned by Cosign wrap exactly one of them, so callers
// (and the HTTP layer) can tell a malformed request from a refusal that is
// evidence about the log.
var (
	// ErrInvalid: the request itself is bad: wrong origin, unusable proof
	// encoding, or a checkpoint that the pinned log key did not sign.
	ErrInvalid = errors.New("invalid checkpoint")
	// ErrInconsistent: the checkpoint contradicts what this witness has
	// already cosigned (a split view, a rewritten history, a timestamp that
	// went backwards). This is the case witnesses exist for.
	ErrInconsistent = errors.New("checkpoint is inconsistent with the last cosigned checkpoint")
	// ErrStale: the checkpoint is older than one already cosigned.
	ErrStale = errors.New("checkpoint is older than the last cosigned checkpoint")
	// ErrClock: the checkpoint is dated further in the future than the
	// witness's clock allows.
	ErrClock = errors.New("checkpoint timestamp is too far in the future")
)

type config struct {
	Version int `json:"version"`
	// Origin, if set, is the only log origin this witness will cosign. If
	// empty the origin is fixed by the first checkpoint cosigned.
	Origin string `json:"origin,omitempty"`
}

// State is the witness's entire durable memory.
type State struct {
	Checkpoint  log.SignedCheckpoint `json:"checkpoint"`
	Cosignature Cosignature          `json:"cosignature"`
}

// CosignRequest is the body of POST /v1/cosign.
type CosignRequest struct {
	Checkpoint log.SignedCheckpoint `json:"checkpoint"`
	// ConsistencyProof proves that the tree of the witness's last cosigned
	// size is a prefix of Checkpoint's tree (RFC 6962). It is empty when the
	// witness has no state, when the last cosigned size was 0, or when the
	// checkpoint has the same size.
	ConsistencyProof []merkle.Hash `json:"consistency_proof"`
}

// CosignResponse is the body of a successful POST /v1/cosign.
type CosignResponse struct {
	Cosignature Cosignature `json:"cosignature"`
}

// KeyInfo identifies a witness key.
type KeyInfo struct {
	Fingerprint string `json:"key_fingerprint"`
	PublicKey   []byte `json:"public_key"`
}

// StateResponse is the body of GET /v1/state.
type StateResponse struct {
	// Origin is the log origin the witness follows, once known.
	Origin string `json:"origin,omitempty"`
	// LogKeyFingerprint is the fingerprint of the pinned log key.
	LogKeyFingerprint string  `json:"log_key_fingerprint"`
	Witness           KeyInfo `json:"witness"`
	// State is absent until the first cosignature.
	State *State `json:"state,omitempty"`
}

// CosignedCheckpoint is a log checkpoint together with witness
// cosignatures of it. It is what a log serves at GET /v1/cosignatures.
type CosignedCheckpoint struct {
	Checkpoint   log.SignedCheckpoint `json:"checkpoint"`
	Cosignatures []Cosignature        `json:"cosignatures"`
	// Receipt is present when the request named an entry index: its
	// inclusion proof relative to Checkpoint.
	Receipt *log.Receipt `json:"receipt,omitempty"`
}

// Witness is an open witness. It is safe for concurrent use; only one
// process may use a witness directory at a time.
type Witness struct {
	dir     string
	cfg     config
	sk      *pqsig.PrivateKey
	pk      *pqsig.PublicKey
	logKey  *pqsig.PublicKey
	now     func() time.Time
	maxSkew time.Duration

	mu    sync.Mutex
	state *State
	lock  *os.File // held while the witness is open for cosigning; nil when read-only
}

// Init creates a new witness in dir: a fresh ML-DSA-65 key, and a copy of the
// public key of the log it will follow. If origin is empty the witness fixes
// the origin on the first checkpoint it cosigns. It refuses to touch an
// existing witness.
func Init(dir string, logKey *pqsig.PublicKey, origin string) (*pqsig.PublicKey, error) {
	if origin != "" {
		if err := (log.Checkpoint{Origin: origin, Timestamp: time.Unix(1, 0)}).Validate(); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	lock, err := dirlock.Lock(dir)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if _, err := os.Stat(filepath.Join(dir, FileConfig)); err == nil {
		return nil, fmt.Errorf("a witness already exists in %s", dir)
	}
	sk, err := pqsig.GenerateKey()
	if err != nil {
		return nil, err
	}
	pk := sk.Public()
	cfg, err := json.Marshal(config{Version: formatVersion, Origin: origin})
	if err != nil {
		return nil, err
	}
	if err := pqsig.WritePrivateKeyFile(filepath.Join(dir, FileKey), sk); err != nil {
		return nil, err
	}
	if err := pqsig.WritePublicKeyFile(filepath.Join(dir, FilePub), pk); err != nil {
		return nil, err
	}
	if err := pqsig.WritePublicKeyFile(filepath.Join(dir, FileLogKey), logKey); err != nil {
		return nil, err
	}
	// The config file is written last: its presence marks a complete witness.
	if err := writeAtomic(filepath.Join(dir, FileConfig), append(cfg, '\n'), 0o644); err != nil {
		return nil, err
	}
	return pk, nil
}

// Open opens the witness in dir for cosigning and takes an exclusive lock on
// the folder until Close: two processes that each hold the witness's key and
// its own idea of the last checkpoint could be shown different histories and
// cosign both. A second Open returns ErrLocked.
func Open(dir string) (*Witness, error) {
	if _, err := os.Stat(filepath.Join(dir, FileConfig)); err != nil {
		return OpenReadOnly(dir) // reports a missing witness in the usual words
	}
	lock, err := dirlock.Lock(dir)
	if err != nil {
		return nil, err
	}
	w, err := OpenReadOnly(dir)
	if err != nil {
		lock.Close()
		return nil, err
	}
	w.lock = lock
	return w, nil
}

// Close releases the lock taken by Open. It is safe to call on a witness from
// OpenReadOnly.
func (w *Witness) Close() error {
	if w.lock == nil {
		return nil
	}
	err := w.lock.Close()
	w.lock = nil
	return err
}

// ErrLocked means another process has the witness folder open.
var ErrLocked = dirlock.ErrLocked

// OpenReadOnly opens the witness in dir without taking the lock, to read its
// keys and last checkpoint while a server runs. Do not use it to cosign.
func OpenReadOnly(dir string) (*Witness, error) {
	data, err := os.ReadFile(filepath.Join(dir, FileConfig))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no witness found in %s (run `forelock witness init`)", dir)
		}
		return nil, err
	}
	w := &Witness{dir: dir, now: time.Now, maxSkew: DefaultMaxSkew}
	if err := json.Unmarshal(data, &w.cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", FileConfig, err)
	}
	if w.cfg.Version != formatVersion {
		return nil, fmt.Errorf("unsupported witness format version %d", w.cfg.Version)
	}
	if w.sk, err = pqsig.ReadPrivateKeyFile(filepath.Join(dir, FileKey)); err != nil {
		return nil, fmt.Errorf("reading witness key: %w", err)
	}
	w.pk = w.sk.Public()
	if w.logKey, err = pqsig.ReadPublicKeyFile(filepath.Join(dir, FileLogKey)); err != nil {
		return nil, fmt.Errorf("reading %s: %w", FileLogKey, err)
	}
	sdata, err := os.ReadFile(filepath.Join(dir, FileState))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		var st State
		if err := json.Unmarshal(sdata, &st); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", FileState, err)
		}
		if err := w.checkState(&st); err != nil {
			return nil, fmt.Errorf("%s is not trustworthy: %w", FileState, err)
		}
		w.state = &st
	}
	return w, nil
}

// checkState verifies a loaded state against the witness's own keys.
func (w *Witness) checkState(st *State) error {
	if err := st.Checkpoint.Verify(w.logKey); err != nil {
		return err
	}
	if w.cfg.Origin != "" && st.Checkpoint.Origin != w.cfg.Origin {
		return fmt.Errorf("origin %q differs from configured origin %q", st.Checkpoint.Origin, w.cfg.Origin)
	}
	return st.Cosignature.Verify(st.Checkpoint.Checkpoint, w.pk)
}

// KeyInfo returns the witness's public key and fingerprint.
func (w *Witness) KeyInfo() KeyInfo {
	return KeyInfo{Fingerprint: w.pk.Fingerprint(), PublicKey: w.pk.Bytes()}
}

// PublicKey returns the witness's public key.
func (w *Witness) PublicKey() *pqsig.PublicKey { return w.pk }

// LogKey returns the log key this witness follows.
func (w *Witness) LogKey() *pqsig.PublicKey { return w.logKey }

// Origin returns the origin the witness follows, or "" if not yet fixed.
func (w *Witness) Origin() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.originLocked()
}

func (w *Witness) originLocked() string {
	if w.state != nil {
		return w.state.Checkpoint.Origin
	}
	return w.cfg.Origin
}

// Snapshot returns the witness's description for GET /v1/state.
func (w *Witness) Snapshot() StateResponse {
	w.mu.Lock()
	defer w.mu.Unlock()
	r := StateResponse{
		Origin:            w.originLocked(),
		LogKeyFingerprint: w.logKey.Fingerprint(),
		Witness:           w.KeyInfo(),
	}
	if w.state != nil {
		st := *w.state
		r.State = &st
	}
	return r
}

// Cosign decides whether to cosign req.Checkpoint.
//
// It is cosigned only if (1) the pinned log key signed it and its origin is
// the one followed, (2) it is not dated implausibly far in the future, and
// (3) it provably extends the last checkpoint this witness cosigned: same or
// larger tree, a valid RFC 6962 consistency proof, and a timestamp that has
// not gone backwards. The state is made durable before the cosignature is
// returned, so a cosignature is never issued for a tree the witness could
// later forget.
//
// A request for the exact tree head already cosigned returns the stored
// cosignature unchanged, keeping the earliest observation time.
func (w *Witness) Cosign(req CosignRequest) (Cosignature, error) {
	cp := req.Checkpoint
	if err := cp.Verify(w.logKey); err != nil {
		return Cosignature{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if cp.TreeSize == 0 && cp.RootHash != merkle.EmptyRoot() {
		return Cosignature{}, fmt.Errorf("%w: empty tree must have the empty root", ErrInvalid)
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if o := w.originLocked(); o != "" && cp.Origin != o {
		return Cosignature{}, fmt.Errorf("%w: this witness follows origin %q, not %q", ErrInvalid, o, cp.Origin)
	}
	now := w.now().UTC().Truncate(time.Second)
	if cp.Timestamp.After(now.Add(w.maxSkew)) {
		return Cosignature{}, fmt.Errorf("%w: checkpoint is dated %s, witness clock reads %s",
			ErrClock, cp.Timestamp.UTC().Format(timestampLayout), now.Format(timestampLayout))
	}

	if old := w.state; old != nil {
		oc := old.Checkpoint
		switch {
		case cp.TreeSize < oc.TreeSize:
			return Cosignature{}, fmt.Errorf("%w: size %d, last cosigned size is %d", ErrStale, cp.TreeSize, oc.TreeSize)
		case cp.TreeSize == oc.TreeSize:
			if cp.RootHash != oc.RootHash {
				return Cosignature{}, fmt.Errorf("%w: two different trees of size %d (root %s, previously %s): split view",
					ErrInconsistent, cp.TreeSize, cp.RootHash, oc.RootHash)
			}
			if len(req.ConsistencyProof) != 0 {
				return Cosignature{}, fmt.Errorf("%w: a same-size checkpoint takes no consistency proof", ErrInvalid)
			}
			return old.Cosignature, nil
		}
		if cp.Timestamp.Before(oc.Timestamp) {
			return Cosignature{}, fmt.Errorf("%w: timestamp %s is earlier than the last cosigned checkpoint's %s",
				ErrInconsistent, cp.Timestamp.UTC().Format(timestampLayout), oc.Timestamp.UTC().Format(timestampLayout))
		}
		if oc.TreeSize == 0 {
			if len(req.ConsistencyProof) != 0 {
				return Cosignature{}, fmt.Errorf("%w: every tree extends the empty tree; the proof must be empty", ErrInvalid)
			}
		} else if err := merkle.VerifyConsistency(oc.TreeSize, cp.TreeSize, oc.RootHash, cp.RootHash, req.ConsistencyProof); err != nil {
			return Cosignature{}, fmt.Errorf("%w: tree of size %d is not an extension of the cosigned tree of size %d: %v",
				ErrInconsistent, cp.TreeSize, oc.TreeSize, err)
		}
		if now.Before(old.Cosignature.Timestamp) {
			now = old.Cosignature.Timestamp // never go backwards
		}
	} else if len(req.ConsistencyProof) != 0 {
		return Cosignature{}, fmt.Errorf("%w: this witness has no state yet; the proof must be empty", ErrInvalid)
	}

	cos, err := Sign(w.sk, cp.Checkpoint, now)
	if err != nil {
		return Cosignature{}, err
	}
	next := &State{Checkpoint: cp, Cosignature: cos}
	if err := w.persist(next); err != nil {
		return Cosignature{}, fmt.Errorf("could not store state: %w", err)
	}
	w.state = next
	return cos, nil
}

func (w *Witness) persist(st *State) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(w.dir, FileState), append(data, '\n'), 0o600)
}

// writeAtomic durably replaces path with data: write to a temporary file,
// fsync it, rename it over path and fsync the directory.
func writeAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	_ = d.Sync() // unsupported on some platforms; the file itself is synced
	return nil
}
