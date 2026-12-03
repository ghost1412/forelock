// Command fake-calendar is a FAKE OpenTimestamps calendar server for demos and
// offline testing of `forelock ots`. It speaks the calendar HTTP protocol
// (POST /digest, GET /timestamp/<commitment>) but is connected to no Bitcoin
// network: once --delay has passed it "completes" a commitment by returning a
// Bitcoin attestation for an invented block, and writes the 80-byte header of
// that invented block (hex) to --header-out so the verification flags can be
// shown working. Nothing it produces is evidence of anything.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"github.com/ghost1412/forelock/pkg/ots"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "address to listen on")
	delay := flag.Duration("delay", 0, "how long a commitment stays pending before it is 'completed'")
	headerOut := flag.String("header-out", "", "write the invented block header (hex) here when a commitment completes")
	height := flag.Uint64("height", 1000000, "block height of the invented block")
	flag.Parse()

	salt := []byte("fake-calendar-salt")
	pre := []byte("fake-calendar-block-prefix")

	var mu sync.Mutex
	submitted := map[string]time.Time{} // hex of the pending-node message -> submission time

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	url := "http://" + ln.Addr().String()

	mux := http.NewServeMux()
	mux.HandleFunc("POST /digest", func(w http.ResponseWriter, r *http.Request) {
		commit, err := io.ReadAll(io.LimitReader(r.Body, 33))
		if err != nil || len(commit) != 32 {
			http.Error(w, "need a 32-byte digest", http.StatusBadRequest)
			return
		}
		p, _ := ots.NewPending(url)
		ts := &ots.Timestamp{}
		ts.Then(ots.OpAppend, salt).Then(ots.OpSHA256, nil).AddAttestation(p)
		out, _ := ots.MarshalTimestamp(ts)
		node := sha256.Sum256(append(append([]byte(nil), commit...), salt...))
		mu.Lock()
		submitted[hex.EncodeToString(node[:])] = time.Now()
		mu.Unlock()
		w.Write(out)
	})
	mux.HandleFunc("GET /timestamp/{commitment}", func(w http.ResponseWriter, r *http.Request) {
		key := strings.ToLower(r.PathValue("commitment"))
		mu.Lock()
		at, ok := submitted[key]
		mu.Unlock()
		if !ok || time.Since(at) < *delay {
			http.Error(w, "Pending confirmation in Bitcoin blockchain", http.StatusNotFound)
			return
		}
		node, _ := hex.DecodeString(key)
		root := sha256.Sum256(append(append([]byte(nil), pre...), node...))
		bc, _ := ots.NewBitcoin(*height)
		ts := &ots.Timestamp{}
		ts.Then(ots.OpPrepend, pre).Then(ots.OpSHA256, nil).AddAttestation(bc)
		out, _ := ots.MarshalTimestamp(ts)
		if *headerOut != "" {
			hdr := make([]byte, 80)
			hdr[0] = 1
			copy(hdr[36:68], root[:])
			t := uint32(time.Now().Unix())
			hdr[68], hdr[69], hdr[70], hdr[71] = byte(t), byte(t>>8), byte(t>>16), byte(t>>24)
			os.WriteFile(*headerOut, []byte(hex.EncodeToString(hdr)+"\n"), 0o644)
		}
		w.Write(out)
	})

	srv := &http.Server{Handler: mux}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() { <-ctx.Done(); srv.Close() }()
	fmt.Printf("FAKE calendar listening on %s (no Bitcoin behind it)\n", url)
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
