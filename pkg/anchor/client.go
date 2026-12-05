package anchor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/witness"
)

// maxResponseBytes bounds what a client will read from a log server.
const maxResponseBytes = 32 << 20

// Client submits entries to a remote `forelock log serve` instance.
type Client struct {
	// BaseURL is the server root, e.g. "https://log.example.org".
	BaseURL string
	// HTTP is the client used for requests; nil selects one with a timeout.
	HTTP *http.Client
	// Token, if set, is sent with submissions as a bearer token, for a server
	// run with --token-file.
	Token string
}

// Submit implements Submitter via POST /v1/entries.
func (c *Client) Submit(ctx context.Context, entries []log.Entry) (*log.Result, error) {
	body, err := json.Marshal(log.SubmitRequest{Entries: entries})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimSuffix(c.BaseURL, "/")+"/v1/entries", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseBytes {
		return nil, errors.New("server response is too large")
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return nil, fmt.Errorf("server returned %s: %s", resp.Status, e.Error)
		}
		return nil, fmt.Errorf("server returned %s", resp.Status)
	}
	var res log.Result
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, fmt.Errorf("decoding server response: %w", err)
	}
	return &res, nil
}

// maxRetryWait is the longest Retry-After the client waits out.
const maxRetryWait = 30 * time.Second

// do sends req, waiting and trying again while the server answers 429 with a
// short Retry-After. A server refuses with 429 before it acts on a request, so
// sending a submission again does not append it twice.
func (c *Client) do(req *http.Request) (*http.Response, error) {
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	for try := 1; ; try++ {
		resp, err := hc.Do(req)
		if err != nil || resp.StatusCode != http.StatusTooManyRequests || try == 10 {
			return resp, err
		}
		secs, err := strconv.Atoi(resp.Header.Get("Retry-After"))
		wait := time.Duration(secs) * time.Second
		if err != nil || wait <= 0 || wait > maxRetryWait {
			return resp, nil
		}
		resp.Body.Close()
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(wait):
		}
		if req.GetBody != nil {
			if req.Body, err = req.GetBody(); err != nil {
				return nil, err
			}
		}
	}
}

// ErrNotCosignedYet is returned by Client.Cosigned when the log has no
// matching cosigned checkpoint yet.
var ErrNotCosignedYet = errors.New("no cosigned checkpoint yet")

// ErrNoWitnesses is returned by Client.Cosigned when the log is not
// configured with any witness.
var ErrNoWitnesses = errors.New("the log has no witnesses configured (start it with `forelock log serve --witness URL`)")

// Checkpoint fetches the log's latest checkpoint and key (GET /v1/checkpoint).
func (c *Client) Checkpoint(ctx context.Context) (*log.CheckpointResponse, error) {
	var r log.CheckpointResponse
	if err := c.get(ctx, "/v1/checkpoint", nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Cosigned asks the log for the cosigned checkpoint with the smallest tree
// size that is at least minSize and carries at least minCosigs distinct
// cosignatures. If index is not nil the answer includes that entry's
// inclusion proof relative to the returned checkpoint. It returns
// ErrNotCosignedYet if there is none.
func (c *Client) Cosigned(ctx context.Context, minSize uint64, minCosigs int, index *uint64) (*witness.CosignedCheckpoint, error) {
	q := url.Values{}
	q.Set("min_size", strconv.FormatUint(minSize, 10))
	q.Set("min_cosigs", strconv.Itoa(max(minCosigs, 1)))
	if index != nil {
		q.Set("index", strconv.FormatUint(*index, 10))
	}
	var r witness.CosignedCheckpoint
	if err := c.get(ctx, "/v1/cosignatures", q, &r); err != nil {
		var se *statusError
		if errors.As(err, &se) && se.status == http.StatusNotFound {
			switch {
			case strings.HasPrefix(se.msg, "no cosigned checkpoint"):
				return nil, ErrNotCosignedYet
			case strings.HasPrefix(se.msg, "this log has no witnesses"):
				return nil, ErrNoWitnesses
			}
		}
		return nil, err
	}
	return &r, nil
}

type statusError struct {
	status int
	msg    string
}

func (e *statusError) Error() string { return fmt.Sprintf("server returned %d: %s", e.status, e.msg) }

func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	u := strings.TrimSuffix(c.BaseURL, "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxResponseBytes {
		return errors.New("server response is too large")
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		msg := resp.Status
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			msg = e.Error
		}
		return &statusError{resp.StatusCode, msg}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decoding server response: %w", err)
	}
	return nil
}
