package witness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const maxResponseBytes = 4 << 20

// HTTPError is returned by Client when the witness answers with a non-200
// status. Status 409 is a refusal that is evidence about the log (see
// ErrInconsistent, ErrStale, ErrClock); 422 means the request was invalid.
type HTTPError struct {
	Status  int
	Message string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("witness returned %d: %s", e.Status, e.Message)
}

// Client talks to a `forelock witness serve` instance.
type Client struct {
	// BaseURL is the witness root, e.g. "http://127.0.0.1:8081".
	BaseURL string
	// HTTP is the client used for requests; nil selects one with a timeout.
	HTTP *http.Client
	// Token, if set, is sent with cosign requests as a bearer token, for a
	// witness run with --token-file.
	Token string
}

// State fetches GET /v1/state.
func (c *Client) State(ctx context.Context) (*StateResponse, error) {
	var r StateResponse
	if err := c.do(ctx, http.MethodGet, "/v1/state", nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Cosign posts a cosign request and returns the witness's cosignature.
func (c *Client) Cosign(ctx context.Context, req CosignRequest) (*Cosignature, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var r CosignResponse
	if err := c.do(ctx, http.MethodPost, "/v1/cosign", body, &r); err != nil {
		return nil, err
	}
	return &r.Cosignature, nil
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.BaseURL, "/")+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" && method == http.MethodPost {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxResponseBytes {
		return errors.New("witness response is too large")
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		msg := resp.Status
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			msg = e.Error
		}
		return &HTTPError{Status: resp.StatusCode, Message: msg}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decoding witness response: %w", err)
	}
	return nil
}
