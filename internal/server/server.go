// Package server implements the HTTP API of a Forelock transparency log.
//
//	POST /v1/entries              append entries, returns checkpoint + receipts
//	GET  /v1/checkpoint           latest signed checkpoint and the log key
//	GET  /v1/proof/{index}        inclusion proof against the latest checkpoint
//	GET  /v1/consistency?old=&new= consistency proof between two tree sizes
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

	"github.com/ghost1412/forelock/pkg/log"
)

// MaxBodyBytes bounds the size of a request body.
const MaxBodyBytes = 4 << 20

type server struct {
	log    *log.Log
	logger *slog.Logger
}

// New returns the HTTP handler serving l. A nil logger selects slog.Default().
func New(l *log.Log, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	s := &server{log: l, logger: logger}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/entries", s.entries)
	mux.HandleFunc("/v1/checkpoint", s.checkpoint)
	mux.HandleFunc("/v1/proof/{index}", s.proof)
	mux.HandleFunc("/v1/consistency", s.consistency)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	return mux
}

func (s *server) entries(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) {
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
