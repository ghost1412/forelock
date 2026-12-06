// Package server implements the HTTP API of a Forelock transparency log.
//
//	POST /v1/entries              append entries, returns checkpoint + receipts
//	GET  /v1/checkpoint           latest signed checkpoint and the log key
//	GET  /v1/proof/{index}        inclusion proof against the latest checkpoint
//	GET  /v1/consistency?old=&new= consistency proof between two tree sizes
//
// When witnesses are configured (WithCosigner) it also serves
//
//	GET  /v1/cosignatures?min_size=&min_cosigs=&index=  witness-cosigned checkpoint
//	GET  /v1/witnesses            state of each configured witness
//
// Every response, including every error, is JSON.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/ghost1412/forelock/internal/cosigner"
	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/witness"
)

// MaxBodyBytes bounds the size of a request body.
const MaxBodyBytes = 4 << 20

type server struct {
	log    *log.Log
	logger *slog.Logger
	cos    *cosigner.Cosigner

	tokens       [][32]byte // SHA-256 of each accepted append token
	posts, reads *limiter
}

// Option configures New.
type Option func(*server)

// WithCosigner makes the log serve witness cosignatures and notify c about
// every new checkpoint.
func WithCosigner(c *cosigner.Cosigner) Option { return func(s *server) { s.cos = c } }

// New returns the HTTP handler serving l. A nil logger selects slog.Default().
func New(l *log.Log, logger *slog.Logger, opts ...Option) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	s := &server{log: l, logger: logger}
	for _, o := range opts {
		o(s)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/entries", s.entries)
	mux.HandleFunc("/v1/checkpoint", s.checkpoint)
	mux.HandleFunc("/v1/proof/{index}", s.proof)
	mux.HandleFunc("/v1/consistency", s.consistency)
	mux.HandleFunc("/v1/cosignatures", s.cosignatures)
	mux.HandleFunc("/v1/witnesses", s.witnesses)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	return s.limit(mux)
}

func (s *server) entries(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) {
		return
	}
	if !s.authorized(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, "this log needs a valid token to append")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req log.SubmitRequest
	if err := dec.Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body exceeds %d bytes", MaxBodyBytes))
			return
		}
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid JSON: unexpected data after the request object")
		return
	}
	if len(req.Entries) == 0 {
		writeError(w, http.StatusBadRequest, "entries must not be empty")
		return
	}
	if len(req.Entries) > log.MaxBatch {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("at most %d entries per request", log.MaxBatch))
		return
	}
	for i, e := range req.Entries {
		if err := e.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("entry %d: %v", i, err))
			return
		}
	}
	res, err := s.log.Append(req.Entries)
	if err != nil {
		s.logger.Error("append failed", "err", err)
		writeError(w, http.StatusInternalServerError, "could not store entries")
		return
	}
	if s.cos != nil {
		s.cos.Notify()
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) checkpoint(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, log.CheckpointResponse{KeyInfo: s.log.KeyInfo(), Checkpoint: s.log.Checkpoint()})
}

func (s *server) proof(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodGet) {
		return
	}
	index, err := strconv.ParseUint(r.PathValue("index"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "index must be a non-negative integer")
		return
	}
	if size := s.log.Checkpoint().TreeSize; index >= size {
		writeError(w, http.StatusNotFound, fmt.Sprintf("index %d does not exist (tree size %d)", index, size))
		return
	}
	res, err := s.log.Proof(index)
	if err != nil {
		s.logger.Error("proof failed", "index", index, "err", err)
		writeError(w, http.StatusInternalServerError, "could not build proof")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) consistency(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodGet) {
		return
	}
	q := r.URL.Query()
	old, err1 := strconv.ParseUint(q.Get("old"), 10, 64)
	cur, err2 := strconv.ParseUint(q.Get("new"), 10, 64)
	if err1 != nil || err2 != nil {
		writeError(w, http.StatusBadRequest, "query parameters old and new are required non-negative integers")
		return
	}
	size := s.log.Checkpoint().TreeSize
	if old == 0 || old > cur || cur > size {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("need 0 < old <= new <= %d", size))
		return
	}
	proof, err := s.log.Consistency(old, cur)
	if err != nil {
		s.logger.Error("consistency failed", "old", old, "new", cur, "err", err)
		writeError(w, http.StatusInternalServerError, "could not build proof")
		return
	}
	writeJSON(w, http.StatusOK, log.ConsistencyResponse{Old: old, New: cur, Proof: proof})
}

// method enforces the HTTP method, answering with a JSON 405 otherwise.
func method(w http.ResponseWriter, r *http.Request, allowed string) bool {
	if r.Method == allowed {
		return true
	}
	w.Header().Set("Allow", allowed)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed; use "+allowed)
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"encoding failed"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	w.Write(append(body, '\n'))
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *server) cosignatures(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodGet) {
		return
	}
	if s.cos == nil {
		writeError(w, http.StatusNotFound, "this log has no witnesses configured")
		return
	}
	q := r.URL.Query()
	minSize, minCosigs := uint64(0), 1
	if v := q.Get("min_size"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "min_size must be a non-negative integer")
			return
		}
		minSize = n
	}
	if v := q.Get("min_cosigs"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			writeError(w, http.StatusBadRequest, "min_cosigs must be an integer from 1 to 1000")
			return
		}
		minCosigs = n
	}
	var index *uint64
	if v := q.Get("index"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "index must be a non-negative integer")
			return
		}
		index = &n
	}
	cc, ok := s.cos.Find(minSize, minCosigs)
	if !ok {
		writeError(w, http.StatusNotFound, "no cosigned checkpoint matches yet")
		return
	}
	if index != nil {
		if *index >= cc.Checkpoint.TreeSize {
			writeError(w, http.StatusNotFound, fmt.Sprintf("index %d is not in the cosigned tree of size %d", *index, cc.Checkpoint.TreeSize))
			return
		}
		proof, err := s.log.InclusionProofAt(*index, cc.Checkpoint.TreeSize)
		if err != nil {
			s.logger.Error("proof failed", "index", *index, "err", err)
			writeError(w, http.StatusInternalServerError, "could not build proof")
			return
		}
		cc.Receipt = &log.Receipt{Index: *index, InclusionProof: proof}
	}
	writeJSON(w, http.StatusOK, cc)
}

func (s *server) witnesses(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodGet) {
		return
	}
	if s.cos == nil {
		writeError(w, http.StatusNotFound, "this log has no witnesses configured")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"witnesses": s.cos.Status()})
}

// maxWitnessBody bounds a cosign request: a checkpoint and a proof of at
// most a few dozen hashes.
const maxWitnessBody = 1 << 20

// NewWitness returns the HTTP handler of a witness:
//
//	POST /v1/cosign   body {checkpoint, consistency_proof} -> {cosignature}
//	GET  /v1/state    the witness key, pinned log key and last cosigned checkpoint
//
// Status codes: 400 malformed JSON, 405 wrong method, 409 refusal that is
// evidence about the log (inconsistent, stale, clock), 413 body too large,
// 422 invalid checkpoint, 500 storage failure.
//
// WithTokens makes POST /v1/cosign need a bearer token, and WithRateLimit
// limits each client address, as for a log. Nothing else changes.
func NewWitness(wi *witness.Witness, logger *slog.Logger, opts ...Option) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	s := &server{logger: logger}
	for _, o := range opts {
		o(s)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/state", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, http.MethodGet) {
			return
		}
		writeJSON(w, http.StatusOK, wi.Snapshot())
	})
	mux.HandleFunc("/v1/cosign", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, http.MethodPost) {
			return
		}
		if !s.authorized(r) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "this witness needs a valid token to cosign")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxWitnessBody)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var req witness.CosignRequest
		if err := dec.Decode(&req); err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body exceeds %d bytes", maxWitnessBody))
				return
			}
			writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid JSON: unexpected data after the request object")
			return
		}
		if len(req.ConsistencyProof) > 64 {
			writeError(w, http.StatusUnprocessableEntity, "consistency proof is too long")
			return
		}
		cos, err := wi.Cosign(req)
		switch {
		case err == nil:
			writeJSON(w, http.StatusOK, witness.CosignResponse{Cosignature: cos})
		case errors.Is(err, witness.ErrInconsistent), errors.Is(err, witness.ErrStale), errors.Is(err, witness.ErrClock):
			logger.Warn("refused to cosign", "err", err)
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, witness.ErrInvalid):
			writeError(w, http.StatusUnprocessableEntity, err.Error())
		default:
			logger.Error("cosign failed", "err", err)
			writeError(w, http.StatusInternalServerError, "could not cosign")
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	return s.limit(mux)
}
