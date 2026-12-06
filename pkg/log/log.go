package log

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/pqsig"
)

// Files that make up a log directory.
const (
	FileConfig      = "log.json"          // origin and format version
	FileKey         = "log.key"           // private signing key (mode 0600)
	FilePub         = "log.pub"           // public key to publish
	FileEntries     = "entries.jsonl"     // one JSON entry per line, append-only
	FileCheckpoints = "checkpoints.jsonl" // one signed checkpoint per line, append-only
	FileSLHKey      = "slh.key"           // optional SLH-DSA private key (mode 0600); its presence turns on dual signing
	FileSLHPub      = "slh.pub"           // optional SLH-DSA public key to publish
)

// MaxBatch is the largest number of entries accepted by one Append call.
const MaxBatch = 1000

const formatVersion = 1

type config struct {
	Version int    `json:"version"`
	Origin  string `json:"origin"`
}

// Init creates a new log in dir: a fresh ML-DSA-65 key, an empty entry file
// and a signed checkpoint for the empty tree. If origin is empty one is
// derived from the key fingerprint. It refuses to touch an existing log.
func Init(dir, origin string) (*pqsig.PublicKey, error) {
	pk, _, err := initLog(dir, origin, false)
	return pk, err
}

// InitDual is like Init but also creates an SLH-DSA-SHAKE-128s key, and every
// checkpoint of the log, the first one included, is signed with both keys.
func InitDual(dir, origin string) (*pqsig.PublicKey, *pqsig.SLHPublicKey, error) {
	return initLog(dir, origin, true)
}

func initLog(dir, origin string, dual bool) (*pqsig.PublicKey, *pqsig.SLHPublicKey, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	lock, err := lockDir(dir)
	if err != nil {
		return nil, nil, err
	}
	defer lock.Close()
	if _, err := os.Stat(filepath.Join(dir, FileConfig)); err == nil {
		return nil, nil, fmt.Errorf("a log already exists in %s", dir)
	}
	// Best effort, and before any key exists: where it fails, the caller's
	// DirAccess check tells the user the folder is open.
	_ = restrictDir(dir)
	sk, err := pqsig.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	pk := sk.Public()
	if origin == "" {
		origin = "forelock-log/" + pk.Fingerprint()[:16]
	}
	genesisCP := Checkpoint{
		Origin:    origin,
		RootHash:  merkle.EmptyRoot(),
		Timestamp: time.Now().UTC().Truncate(time.Second),
	}
	var (
		genesis SignedCheckpoint
		slhSK   *pqsig.SLHPrivateKey
		slhPK   *pqsig.SLHPublicKey
	)
	if dual {
		if slhSK, err = pqsig.GenerateSLHKey(); err != nil {
			return nil, nil, err
		}
		slhPK = slhSK.Public()
		genesis, err = SignCheckpointDual(sk, slhSK, genesisCP)
	} else {
		genesis, err = SignCheckpoint(sk, genesisCP)
	}
	if err != nil {
		return nil, nil, err
	}
	line, err := json.Marshal(genesis)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := json.Marshal(config{Version: formatVersion, Origin: origin})
	if err != nil {
		return nil, nil, err
	}

	if err := pqsig.WritePrivateKeyFile(filepath.Join(dir, FileKey), sk); err != nil {
		return nil, nil, err
	}
	if err := pqsig.WritePublicKeyFile(filepath.Join(dir, FilePub), pk); err != nil {
		return nil, nil, err
	}
	if dual {
		if err := pqsig.WriteSLHPrivateKeyFile(filepath.Join(dir, FileSLHKey), slhSK); err != nil {
			return nil, nil, err
		}
		if err := pqsig.WriteSLHPublicKeyFile(filepath.Join(dir, FileSLHPub), slhPK); err != nil {
			return nil, nil, err
		}
	}
	if err := writeFile(filepath.Join(dir, FileEntries), nil); err != nil {
		return nil, nil, err
	}
	if err := writeFile(filepath.Join(dir, FileCheckpoints), append(line, '\n')); err != nil {
		return nil, nil, err
	}
	// The config file is written last: its presence marks a complete log.
	if err := writeFile(filepath.Join(dir, FileConfig), append(cfg, '\n')); err != nil {
		return nil, nil, err
	}
	return pk, slhPK, syncDir(dir)
}

// Upgrade turns an existing single-key log into a dual-signing one without
// rewriting its history: it creates an SLH-DSA-SHAKE-128s key (slh.key,
// slh.pub) and appends one new checkpoint, dual-signed, for the current tree.
// Every earlier checkpoint stays exactly as it was (ML-DSA only); every later
// one carries both signatures. It returns ErrLocked if the log is open elsewhere.
//
// Upgrade is safe to repeat after a crash: key files already written are
// reused, and it fails with an error if the log is already dual.
func Upgrade(dir string) (*pqsig.SLHPublicKey, error) {
	if _, err := readConfig(dir); err != nil {
		return nil, err
	}
	lock, err := lockDir(dir)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	_ = restrictDir(dir) // best effort; see initLog
	keyPath, pubPath := filepath.Join(dir, FileSLHKey), filepath.Join(dir, FileSLHPub)
	var slhSK *pqsig.SLHPrivateKey
	if _, err := os.Stat(keyPath); err == nil {
		// Resume an interrupted upgrade, or refuse a finished one.
		if last, err := lastCheckpoint(dir); err != nil {
			return nil, err
		} else if last.IsDual() {
			return nil, fmt.Errorf("the log in %s already signs checkpoints with both keys", dir)
		}
		if slhSK, err = pqsig.ReadSLHPrivateKeyFile(keyPath); err != nil {
			return nil, fmt.Errorf("reading %s: %w", FileSLHKey, err)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if _, err := os.Stat(pubPath); err == nil {
			return nil, fmt.Errorf("%s exists without %s; refusing to guess which key to use", FileSLHPub, FileSLHKey)
		}
		if slhSK, err = pqsig.GenerateSLHKey(); err != nil {
			return nil, err
		}
		if err := pqsig.WriteSLHPrivateKeyFile(keyPath, slhSK); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	if _, err := os.Stat(pubPath); errors.Is(err, os.ErrNotExist) {
		if err := pqsig.WriteSLHPublicKeyFile(pubPath, slhSK.Public()); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else if pub, err := pqsig.ReadSLHPublicKeyFile(pubPath); err != nil {
		return nil, fmt.Errorf("reading %s: %w", FileSLHPub, err)
	} else if !pub.Equal(slhSK.Public()) {
		return nil, fmt.Errorf("%s does not match %s", FileSLHKey, FileSLHPub)
	}
	if err := syncDir(dir); err != nil {
		return nil, err
	}
	// Opening a log that has slh.key but a single-signed latest checkpoint
	// appends the dual-signed checkpoint.
	l, err := openLocked(dir)
	if err != nil {
		return nil, err
	}
	if err := l.Close(); err != nil {
		return nil, err
	}
	return slhSK.Public(), nil
}

// lastCheckpoint returns the last stored checkpoint of the log in dir.
func lastCheckpoint(dir string) (SignedCheckpoint, error) {
	var last SignedCheckpoint
	found := false
	err := readLines(filepath.Join(dir, FileCheckpoints), func(n int, line []byte) error {
		cp, err := decodeCheckpoint(line)
		if err != nil {
			return fmt.Errorf("%s line %d: %w", FileCheckpoints, n, err)
		}
		last, found = cp, true
		return nil
	})
	if err == nil && !found {
		err = fmt.Errorf("%s contains no checkpoint", FileCheckpoints)
	}
	return last, err
}

func writeFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	// Directory fsync is unsupported on some platforms; the file contents
	// have already been synced, so a failure here is not fatal.
	_ = d.Sync()
	return nil
}

// Log is an open, writable log. It is safe for concurrent use by multiple
// goroutines. A log directory has one writer: Open holds a lock on it until
// Close.
type Log struct {
	origin string
	sk     *pqsig.PrivateKey
	pk     *pqsig.PublicKey
	slhSK  *pqsig.SLHPrivateKey // nil unless the log signs with both keys
	slhPK  *pqsig.SLHPublicKey
	now    func() time.Time

	mu          sync.Mutex
	tree        merkle.Tree
	latest      SignedCheckpoint
	entries     *os.File
	entriesSize int64
	checkpoints *os.File
	cpSize      int64
	lock        *os.File // nil when Upgrade holds the lock itself
}

// Open opens the log in dir for appending and reading. Incomplete trailing
// lines left by a crash are discarded (they were never acknowledged), and if
// the last durable entries are not yet covered by a checkpoint a new one is
// signed. It returns ErrLocked if the log is already open for writing.
func Open(dir string) (*Log, error) {
	// Check for a log first, so a wrong path does not leave a lock file behind.
	if _, err := readConfig(dir); err != nil {
		return nil, err
	}
	lock, err := lockDir(dir)
	if err != nil {
		return nil, err
	}
	l, err := openLocked(dir)
	if err != nil {
		lock.Close()
		return nil, err
	}
	l.lock = lock
	return l, nil
}

// openLocked is Open for a caller that already holds the directory lock.
func openLocked(dir string) (*Log, error) {
	cfg, err := readConfig(dir)
	if err != nil {
		return nil, err
	}
	sk, err := pqsig.ReadPrivateKeyFile(filepath.Join(dir, FileKey))
	if err != nil {
		return nil, fmt.Errorf("reading log key: %w", err)
	}
	l := &Log{origin: cfg.Origin, sk: sk, pk: sk.Public(), now: time.Now}
	if err := l.loadSLHKey(dir); err != nil {
		return nil, err
	}

	entriesPath := filepath.Join(dir, FileEntries)
	entriesSize, err := repairTail(entriesPath)
	if err != nil {
		return nil, err
	}
	if err := readLines(entriesPath, func(n int, line []byte) error {
		e, err := decodeEntry(line)
		if err != nil {
			return fmt.Errorf("%s line %d: %w", FileEntries, n, err)
		}
		lh, err := e.LeafHash()
		if err != nil {
			return fmt.Errorf("%s line %d: %w", FileEntries, n, err)
		}
		l.tree.Append(lh)
		return nil
	}); err != nil {
		return nil, err
	}

	cpPath := filepath.Join(dir, FileCheckpoints)
	cpSize, err := repairTail(cpPath)
	if err != nil {
		return nil, err
	}
	var found bool
	if err := readLines(cpPath, func(n int, line []byte) error {
		cp, err := decodeCheckpoint(line)
		if err != nil {
			return fmt.Errorf("%s line %d: %w", FileCheckpoints, n, err)
		}
		l.latest, found = cp, true
		return nil
	}); err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("%s contains no checkpoint", FileCheckpoints)
	}
	if err := l.checkLatest(); err != nil {
		return nil, fmt.Errorf("log in %s is inconsistent (run `forelock log verify`): %w", dir, err)
	}

	if l.entries, err = os.OpenFile(entriesPath, os.O_WRONLY|os.O_APPEND, 0); err != nil {
		return nil, err
	}
	l.entriesSize = entriesSize
	if l.checkpoints, err = os.OpenFile(cpPath, os.O_WRONLY|os.O_APPEND, 0); err != nil {
		l.entries.Close()
		return nil, err
	}
	l.cpSize = cpSize

	// Sign a new checkpoint if entries are not covered yet, or if the log is in
	// dual mode but its latest checkpoint is single-signed (a log that was just
	// upgraded, or whose upgrade was interrupted).
	if l.latest.TreeSize < l.tree.Size() || (l.slhSK != nil && !l.latest.IsDual()) {
		if err := l.signCheckpointLocked(); err != nil {
			l.Close()
			return nil, err
		}
	}
	return l, nil
}

// loadSLHKey loads the optional SLH-DSA key. A log with slh.key signs every
// new checkpoint with both keys; a latest checkpoint that is dual-signed
// while the key is missing is an error, never a silent downgrade.
func (l *Log) loadSLHKey(dir string) error {
	sk, err := pqsig.ReadSLHPrivateKeyFile(filepath.Join(dir, FileSLHKey))
	switch {
	case err == nil:
		pub, err := pqsig.ReadSLHPublicKeyFile(filepath.Join(dir, FileSLHPub))
		if err != nil {
			return fmt.Errorf("reading %s: %w (run `forelock log upgrade --dual` to repair an interrupted upgrade)", FileSLHPub, err)
		}
		if !pub.Equal(sk.Public()) {
			return fmt.Errorf("%s does not match %s", FileSLHKey, FileSLHPub)
		}
		l.slhSK, l.slhPK = sk, pub
		return nil
	case errors.Is(err, os.ErrNotExist):
		return nil
	default:
		return fmt.Errorf("reading SLH-DSA key: %w", err)
	}
}

// checkLatest verifies that the last stored checkpoint matches the tree
// rebuilt from the entries.
func (l *Log) checkLatest() error {
	if l.latest.Origin != l.origin {
		return fmt.Errorf("checkpoint origin %q differs from log origin %q", l.latest.Origin, l.origin)
	}
	if l.latest.TreeSize > l.tree.Size() {
		return fmt.Errorf("checkpoint covers %d entries but only %d are stored", l.latest.TreeSize, l.tree.Size())
	}
	root, err := l.tree.Root(l.latest.TreeSize)
	if err != nil {
		return err
	}
	if root != l.latest.RootHash {
		return errors.New("latest checkpoint root does not match the stored entries")
	}
	if err := l.latest.Verify(l.pk); err != nil {
		return err
	}
	if l.latest.IsDual() {
		if l.slhPK == nil {
			return fmt.Errorf("the latest checkpoint is dual-signed but %s is missing: refusing to continue single-signed", FileSLHKey)
		}
		return l.latest.VerifySLH(l.slhPK)
	}
	return nil
}

// Dual reports whether the log signs checkpoints with both ML-DSA-65 and
// SLH-DSA-SHAKE-128s.
func (l *Log) Dual() bool { return l.slhSK != nil }

// Close releases the log's files and its lock.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	err := errors.Join(l.entries.Close(), l.checkpoints.Close())
	if l.lock != nil {
		err = errors.Join(err, l.lock.Close())
	}
	return err
}

// Origin returns the log's origin string.
func (l *Log) Origin() string { return l.origin }

// KeyInfo returns the log's public key and its fingerprint.
func (l *Log) KeyInfo() KeyInfo {
	ki := KeyInfo{Fingerprint: l.pk.Fingerprint(), PublicKey: l.pk.Bytes()}
	if l.slhPK != nil {
		ki.SLHFingerprint, ki.SLHPublicKey = l.slhPK.Fingerprint(), l.slhPK.Bytes()
	}
	return ki
}

// Checkpoint returns the latest signed checkpoint.
func (l *Log) Checkpoint() SignedCheckpoint {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.latest
}

// Append durably adds entries to the log and signs one new checkpoint that
// covers all of them. Entries are fsynced before the checkpoint is created,
// so an acknowledged entry is never lost.
func (l *Log) Append(entries []Entry) (*Result, error) {
	if len(entries) == 0 {
		return nil, errors.New("no entries to append")
	}
	if len(entries) > MaxBatch {
		return nil, fmt.Errorf("too many entries in one batch (max %d)", MaxBatch)
	}
	leaves := make([]merkle.Hash, len(entries))
	var buf []byte
	for i, e := range entries {
		lh, err := e.LeafHash()
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		leaves[i] = lh
		line, err := json.Marshal(e)
		if err != nil {
			return nil, err
		}
		buf = append(append(buf, line...), '\n')
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if err := appendDurably(l.entries, &l.entriesSize, buf); err != nil {
		return nil, fmt.Errorf("writing entries: %w", err)
	}
	first := l.tree.Size()
	for _, lh := range leaves {
		l.tree.Append(lh)
	}
	if err := l.signCheckpointLocked(); err != nil {
		return nil, fmt.Errorf("entries stored but checkpoint failed: %w", err)
	}
	res := &Result{KeyInfo: l.KeyInfo(), Checkpoint: l.latest}
	for i := range entries {
		idx := first + uint64(i)
		proof, err := l.tree.InclusionProof(idx, l.latest.TreeSize)
		if err != nil {
			return nil, err
		}
		res.Receipts = append(res.Receipts, Receipt{Index: idx, InclusionProof: proof})
	}
	return res, nil
}

// signCheckpointLocked signs and durably stores a checkpoint for the current
// tree. The timestamp never goes backwards, even if the clock does.
func (l *Log) signCheckpointLocked() error {
	root, err := l.tree.Root(l.tree.Size())
	if err != nil {
		return err
	}
	ts := l.now().UTC().Truncate(time.Second)
	if ts.Before(l.latest.Timestamp) {
		ts = l.latest.Timestamp
	}
	c := Checkpoint{Origin: l.origin, TreeSize: l.tree.Size(), RootHash: root, Timestamp: ts}
	var cp SignedCheckpoint
	if l.slhSK != nil {
		cp, err = SignCheckpointDual(l.sk, l.slhSK, c)
	} else {
		cp, err = SignCheckpoint(l.sk, c)
	}
	if err != nil {
		return err
	}
	line, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	if err := appendDurably(l.checkpoints, &l.cpSize, append(line, '\n')); err != nil {
		return err
	}
	l.latest = cp
	return nil
}

// appendDurably writes data to the append-only file f and fsyncs it. On
// failure it truncates the file back so no partial record remains.
func appendDurably(f *os.File, size *int64, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		if terr := f.Truncate(*size); terr != nil {
			err = errors.Join(err, terr)
		}
		return err
	}
	*size += int64(len(data))
	return nil
}

// Proof returns the inclusion proof of entry index against the latest
// checkpoint.
func (l *Log) Proof(index uint64) (*Result, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if index >= l.latest.TreeSize {
		return nil, fmt.Errorf("index %d is not covered by a checkpoint (tree size %d)", index, l.latest.TreeSize)
	}
	proof, err := l.tree.InclusionProof(index, l.latest.TreeSize)
	if err != nil {
		return nil, err
	}
	return &Result{
		KeyInfo:    l.KeyInfo(),
		Checkpoint: l.latest,
		Receipts:   []Receipt{{Index: index, InclusionProof: proof}},
	}, nil
}

// InclusionProofAt returns the inclusion proof of entry index in the tree of
// the given size, which must not exceed the latest checkpoint's size. It is
// used to re-base a receipt onto an earlier checkpoint (for example one that
// witnesses cosigned).
func (l *Log) InclusionProofAt(index, size uint64) ([]merkle.Hash, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if size > l.latest.TreeSize {
		return nil, fmt.Errorf("size %d is beyond the latest checkpoint (%d)", size, l.latest.TreeSize)
	}
	if index >= size {
		return nil, fmt.Errorf("index %d is not in a tree of size %d", index, size)
	}
	return l.tree.InclusionProof(index, size)
}

// Consistency returns the proof that the tree of size old is a prefix of the
// tree of size new. It requires 0 < old <= new <= the latest checkpoint size.
func (l *Log) Consistency(old, new uint64) ([]merkle.Hash, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if new > l.latest.TreeSize {
		return nil, fmt.Errorf("size %d is beyond the latest checkpoint (%d)", new, l.latest.TreeSize)
	}
	return l.tree.ConsistencyProof(old, new)
}

func readConfig(dir string) (config, error) {
	var cfg config
	data, err := os.ReadFile(filepath.Join(dir, FileConfig))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, fmt.Errorf("no log found in %s (run `forelock log init`)", dir)
		}
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parsing %s: %w", FileConfig, err)
	}
	if cfg.Version != formatVersion {
		return cfg, fmt.Errorf("unsupported log format version %d", cfg.Version)
	}
	if !originRE.MatchString(cfg.Origin) {
		return cfg, fmt.Errorf("invalid origin %q in %s", cfg.Origin, FileConfig)
	}
	return cfg, nil
}

func decodeEntry(line []byte) (Entry, error) {
	var e Entry
	err := json.Unmarshal(line, &e)
	return e, err
}

func decodeCheckpoint(line []byte) (SignedCheckpoint, error) {
	var c SignedCheckpoint
	err := json.Unmarshal(line, &c)
	return c, err
}

// repairTail truncates path after its last newline, discarding a record whose
// write was interrupted by a crash, and returns the resulting size.
func repairTail(path string) (int64, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := st.Size()
	if size == 0 {
		return 0, nil
	}
	// Scan backwards for the last newline.
	var b [1]byte
	end := size
	for end > 0 {
		if _, err := f.ReadAt(b[:], end-1); err != nil {
			return 0, err
		}
		if b[0] == '\n' {
			break
		}
		end--
	}
	if end != size {
		if err := f.Truncate(end); err != nil {
			return 0, err
		}
		if err := f.Sync(); err != nil {
			return 0, err
		}
	}
	return end, nil
}

// readLines calls fn for every newline-terminated line of path, numbered from
// 1. Blank lines are an error.
func readLines(path string, fn func(n int, line []byte) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	for n := 1; ; n++ {
		line, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			if len(line) != 0 {
				return fmt.Errorf("%s: line %d is not newline-terminated", filepath.Base(path), n)
			}
			return nil
		}
		if err != nil {
			return err
		}
		line = line[:len(line)-1]
		if len(line) == 0 {
			return fmt.Errorf("%s: line %d is empty", filepath.Base(path), n)
		}
		if err := fn(n, line); err != nil {
			return err
		}
	}
}
