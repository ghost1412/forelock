# Run your own log and witness

This walks through a log and one witness on a single machine, with tokens, and
checks the result. It does **not** give you independent witnessing: if you run
the log and the witness yourself, the witness adds nothing a stranger can rely
on. The point of a witness is that someone else runs it, with their own key and
machine. Read [production-readiness.md](production-readiness.md) first.

Everything in the "Steps" section was run on Windows 11 with a build of this
repository (`forelock dev`, Go 1.27), in one folder, on 2026-12-07, using the
commands below. The output shown is from that run; hashes and times differ in
yours.

## Steps

```sh
# 1. A log, with its signing key, and a witness that follows it.
forelock log init --dir log
forelock witness init --dir witness --log-pubkey log/log.pub

# 2. Tokens: one for who may append to the log, one for who may ask the witness.
#    Use long random strings, for example `openssl rand -hex 32`.
echo "put-a-long-random-string-here" > log-tokens.txt
echo "put-another-long-random-string-here" > witness-tokens.txt
echo "http://127.0.0.1:8081 $(cat witness-tokens.txt)" > sent-tokens.txt   # URL TOKEN

# 3. Start both servers (two terminals, or in the background).
forelock witness serve --dir witness --addr 127.0.0.1:8081 --token-file witness-tokens.txt
forelock log serve --dir log --addr 127.0.0.1:8080 --token-file log-tokens.txt \
    --witness http://127.0.0.1:8081 --witness-token-file sent-tokens.txt

# 4. Without the token, appending is refused:
forelock anchor contract.txt --server http://127.0.0.1:8080 --pubkey log/log.pub
#   forelock: server returned 401 Unauthorized: this log needs a valid token to append

# 5. With it, the entry is added and the witness cosignature is collected:
FORELOCK_TOKEN=$(cat log-tokens.txt) forelock anchor contract.txt \
    --server http://127.0.0.1:8080 --pubkey log/log.pub --wait-witnesses
#   witnesses: cosignatures from at least 1 witness(es) included (proof version 2).

# 6. Check it offline, pinned to both keys:
forelock verify contract.txt contract.txt.qproof --pubkey log/log.pub \
    --witness-key witness/witness.pub --quorum 1
#   witnesses:   WITNESSED: 1 trusted witness(es) cosigned (quorum 1 met)

# 7. Change the file and check again:
#   FAILED: artifact does not match the proof: digests or size differ ...
```

Notes on what you just saw:

* The output says "independent witness(es)". That wording describes what a
  witness is meant to be. Here it is you, twice.
* Keep `log/log.key` and `witness/witness.key` private and backed up. There is no
  key rotation yet ([design draft](design/key-rotation.md)).
* A log folder has one writer. While `log serve` runs, anchor through
  `--server`, not `--dir`.
* Publish `log/log.pub` and `witness/witness.pub` (or their fingerprints) where
  verifiers can get them without going through the log.

## Over a network: TLS

The servers speak plain HTTP, so a token sent across a network can be read by
anyone on the path. Put a TLS reverse proxy in front and keep the servers on
`127.0.0.1`. Keep the tokens switched on: otherwise anyone who reaches the proxy
can append. The rate limits see the proxy's address, not the client's
(forwarding headers are not trusted), so all clients share one limit unless you
set `--rate 0 --read-rate 0` and limit at the proxy.

**These two examples were not run by the project.** Neither Caddy nor nginx was
installed when this was written. They are the usual shapes of such a setup;
check them against the proxy's own documentation before relying on them.

Caddy (untested example), certificates fetched automatically:

```
log.example.org {
    reverse_proxy 127.0.0.1:8080
}
```

nginx (untested example), with certificates you already have:

```
server {
    listen 443 ssl;
    server_name log.example.org;
    ssl_certificate     /etc/ssl/log.example.org.pem;
    ssl_certificate_key /etc/ssl/log.example.org.key;
    client_max_body_size 5m;
    location / { proxy_pass http://127.0.0.1:8080; }
}
```

Then anchor with `--server https://log.example.org`.
