package anchor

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

	"github.com/ghost1412/forelock/pkg/log"
)

// maxResponseBytes bounds what a client will read from a log server.
const maxResponseBytes = 32 << 20

// Client submits entries to a remote `forelock log serve` instance.
type Client struct {
	// BaseURL is the server root, e.g. "https://log.example.org".
	BaseURL string
	// HTTP is the client used for requests; nil selects one with a timeout.
	HTTP *http.Client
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
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := hc.Do(req)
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
