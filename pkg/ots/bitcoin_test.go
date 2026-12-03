package ots

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Bitcoin's genesis block header: a public, well-known vector.
const (
	genesisHeader = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c"
	genesisHash   = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
	genesisRoot   = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b" // display order
)

func TestGenesisHeader(t *testing.T) {
	raw := mustHex(t, genesisHeader)
	for name, in := range map[string][]byte{"raw": raw, "hex": []byte(genesisHeader + "\n")} {
		h, err := ParseHeader(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if h.Hash() != genesisHash {
			t.Errorf("%s: hash %s", name, h.Hash())
		}
		mr := h.MerkleRoot()
		if got := InternalToDisplay(mr[:]); got != genesisRoot {
			t.Errorf("%s: root %s", name, got)
		}
		if want := time.Date(2009, 1, 3, 18, 15, 5, 0, time.UTC); !h.Time().Equal(want) {
			t.Errorf("%s: time %v", name, h.Time())
		}
	}
	root, err := ParseMerkleRoot(genesisRoot)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := ParseHeader(raw)
	if root != h.MerkleRoot() {
		t.Fatal("ParseMerkleRoot disagrees with the header")
	}
	for _, bad := range []string{"", "zz", genesisHeader[:158], genesisHeader + "00"} {
		if _, err := ParseHeader([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := ParseMerkleRoot("abcd"); err == nil {
		t.Error("short root accepted")
	}
}

func TestCheckWithHeaderEvidence(t *testing.T) {
	// A proof whose hash path ends in the genesis merkle root: we cannot
	// invert SHA-256, so build the tree backwards from a chosen tip using an
	// append op whose argument is chosen so that the final message is
	// irrelevant, and instead test the matching logic by evidence built from
	// the file's own computed message (header-shaped).
	f, _ := NewFile(make([]byte, 32))
	bc, _ := NewBitcoin(7)
	f.Timestamp.Then(OpSHA256, nil).AddAttestation(bc)
	rep, _ := f.Check(f.Digest, nil)
	var hdr Header
	copy(hdr[36:68], rep.Findings[0].Msg)
	hdr[68], hdr[69], hdr[70], hdr[71] = 0x80, 0x51, 0x01, 0x00 // 86400 s after the epoch
	ev := hdr.Evidence("test header")
	rep, _ = f.Check(f.Digest, []Evidence{ev})
	if rep.Confirmed != 1 {
		t.Fatal("header evidence did not confirm")
	}
	if tm, ok := rep.Earliest(); !ok || !tm.Equal(time.Unix(86400, 0).UTC()) {
		t.Fatalf("earliest %v %v", tm, ok)
	}
	// Evidence without a time confirms but yields no time.
	ev.Time = time.Time{}
	rep, _ = f.Check(f.Digest, []Evidence{ev})
	if _, ok := rep.Earliest(); ok || rep.Confirmed != 1 {
		t.Fatal("time invented")
	}
}

func esploraServer(t *testing.T, height uint64, hash, root string, ts int64, tamper func(map[string]any)) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case fmt.Sprintf("/api/block-height/%d", height):
			fmt.Fprintln(w, hash)
		case "/api/block/" + hash:
			m := map[string]any{"id": hash, "height": height, "timestamp": ts, "merkle_root": root}
			if tamper != nil {
				tamper(m)
			}
			json.NewEncoder(w).Encode(m)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestExplorer(t *testing.T) {
	ctx := context.Background()
	srv := esploraServer(t, 0, genesisHash, genesisRoot, 1231006505, nil)
	ev, err := (&Explorer{BaseURL: srv.URL + "/api"}).Evidence(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := ParseHeader(mustHex(t, genesisHeader))
	if ev.MerkleRoot != h.MerkleRoot() || !ev.Time.Equal(h.Time()) || ev.Height == nil || *ev.Height != 0 {
		t.Fatalf("%+v", ev)
	}
	// Failure modes.
	if _, err := (&Explorer{BaseURL: srv.URL + "/api"}).Evidence(ctx, 5); err == nil {
		t.Error("404 accepted")
	}
	if _, err := (&Explorer{BaseURL: "file:///etc"}).Evidence(ctx, 0); err == nil {
		t.Error("non-http URL accepted")
	}
	for name, tamper := range map[string]func(map[string]any){
		"wrong id":      func(m map[string]any) { m["id"] = hex.EncodeToString(make([]byte, 32)) },
		"wrong height":  func(m map[string]any) { m["height"] = 1 },
		"bad root":      func(m map[string]any) { m["merkle_root"] = "xyz" },
		"missing field": func(m map[string]any) { delete(m, "merkle_root") },
	} {
		bad := esploraServer(t, 0, genesisHash, genesisRoot, 1, tamper)
		if _, err := (&Explorer{BaseURL: bad.URL + "/api"}).Evidence(ctx, 0); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	junk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "not a hash") }))
	t.Cleanup(junk.Close)
	if _, err := (&Explorer{BaseURL: junk.URL}).Evidence(ctx, 0); err == nil {
		t.Error("junk hash accepted")
	}
}
