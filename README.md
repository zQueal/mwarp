# mwarp

Direct encrypted file transfer over parallel TCP connections.

Run `mwarp receive` on a reachable host (for example a VPS). It detects its public address automatically and prints a compact opaque transfer hash. Run `mwarp send <transfer-hash> <files...>` on the other machine. No IP address, hostname, port, tracker, DHT, UDP hole punching, or relay is needed.

Built with **Zig 0.16.0**, stdlib only (zero dependencies).

## Usage

```sh
# Receiver (VPS): prints a transfer hash; no address flags needed
mwarp receive --out ./downloads

# Sender (local PC): copy the printed hash and send files or directories
mwarp send 'm1_AQ0x...' file.zip folder/

# Long-running receiver with a stable hash (supervisor-friendly foreground process)
mwarp receive --daemon --out /home/xanza/downloads

# On the sender: save the VPS hash once, then send by name
mwarp pin vps 'm1_AQ0x...'
mwarp send --id vps database-export.sqlite
```

`mwarp receive` listens on TCP port `9348` by default and prints:

```text
transfer hash: m1_<base64url(version, host, port, token, connections)>
waiting for sender...
```

The hash is opaque URL-safe base64. It does not display an IP address; copy and pass the complete string to `mwarp send`.

Options for `mwarp receive`:

| Flag | Meaning |
| --- | --- |
| `--port N` | TCP listen port. Default `9348`. `0` chooses an ephemeral port. |
| `--connections N` | Number of parallel TCP connections. `1`–`32`, default `4`. Encoded in the transfer hash. |
| `--out DIR` | Existing directory to write received files into. Default `.`. |
| `--resume` | Verify and keep completed 64 KiB chunks from existing `.mwarp-part` files. |
| `--host HOST` | Optional override for the advertised hostname or IP. Normally not needed. |
| `--bind ADDR` | Local listen address. Default `0.0.0.0`. |
| `--daemon` | Stay running in the foreground and accept transfer batches one after another. |
| `--state FILE` | Persist/load the receiver's stable transfer hash in FILE. Default for `--daemon`: `<config-dir>/receive.state`. |
| `--reset` | With `--state`/`--daemon`: generate a new token/hash and overwrite the state file. |

Other commands:

- `mwarp --version` / `mwarp -V`: print the version.
- `mwarp send <transfer-hash> <file-or-dir>...`: connect outbound to the receiver and send the listed files and directories.
- `mwarp s ...` is an alias for `mwarp send ...`; `mwarp r ...` is an alias for `mwarp receive ...`.
- `mwarp send --id NAME <file-or-dir>...`: use a saved hash by name.
- `mwarp pin NAME <transfer-hash>`: save or replace a named device hash.
- `mwarp unpin NAME`: remove a saved hash.
- `mwarp pins`: list saved names and hashes.

The hash payload is `m1_` followed by unpadded URL-safe base64 of: version byte `1`, host length byte, host UTF-8 bytes, big-endian port `u16`, 16-byte random token, and connection count byte. Treat the whole hash as a secret: the random token is the transfer capability and key material. Both sides must run v0.16 or newer for the dynamic work-queue protocol; v0.16 is not wire-compatible with v0.15.x or older tracker/UDP releases. Existing saved hashes and daemon state remain valid because the hash payload format did not change through v0.16.

## Automatic address detection

When `--host` is omitted, the receiver selects the address to advertise automatically:

1. If `--bind` is a specific non-wildcard address, use it.
2. On Linux, read local addresses from `/proc/net/fib_trie`; on macOS use `getifaddrs`; on Windows use Winsock `gethostbyname`. Prefer a public IPv4 address over private addresses so VPS bridge interfaces (Docker/containers) are ignored.
3. If no public local address is found (for example a machine behind NAT), query public HTTPS address-echo services (`api.ipify.org`, `ipv4.icanhazip.com`, `ifconfig.me/ip`) and use the returned public IP. Only the receiver's public address is looked up; file data and the transfer token are never sent to these services.
4. If those are unavailable, fall back to a private local IPv4 address (useful on a LAN or offline network). `--host` overrides all of the above if automatic selection picks the wrong interface.

The sender resolves a hostname in the hash using Zig's `HostName.connect` (happy-eyeballs/DNS support) or parses an IP literal directly.

## Daemon receiver and pinned IDs

`mwarp receive --daemon` is a foreground process intended for process runners such as Supervisor. It binds once, loads or creates a stable transfer hash, prints it, and accepts transfer batches forever. It does not fork into the background. A failed or disconnected transfer logs an error, keeps verified `.mwarp-part` state, and the daemon waits for the next sender. Only one batch is processed at a time.

On first start the daemon creates the state file with a new random token and detected public host. On restart it reuses the same host, port, token, and connection count, so the printed transfer hash stays stable. If `--port`, `--connections`, or `--host` is passed while a state file exists, it must match the saved values or startup fails with `StateMismatch`. Use `--reset` to create a new identity (all pinned senders must then be updated). The state file is written atomically and contains the transfer secret, so it is created with mode `0600` on POSIX.

Changing the connection count or port requires rotating the identity:

```sh
# VPS: create a new stable hash using 32 connections
mwarp receive --daemon --reset --connections 32

# PC: replace the old pinned hash with the newly printed hash
mwarp pin vps 'm1_AQ0x...'
```

```sh
# One-time: start the daemon (or let Supervisor start it), copy its hash
mwarp receive --daemon --out /home/xanza/downloads

# Sender PC: pin the hash under a short name
mwarp pin vps 'm1_AQ0x...'

# Send using the pinned device ID
mwarp send --id vps database-export.sqlite
mwarp send --id vps reports/q4.pdf
```

Saved pins live in `<config-dir>/ids` as `<name> <hash>` lines; the daemon state lives at `<config-dir>/receive.state`. Default config directories:

- Linux/macOS: `$XDG_CONFIG_HOME/mwarp` or `~/.config/mwarp`
- Windows: `%APPDATA%\mwarp` or `%USERPROFILE%\.mwarp`
- Override for scripts/tests: `MWARP_CONFIG_DIR=/absolute/path`

Supervisor example (foreground, restart on crash, logs to its own stdout/stderr):

```ini
[program:mwarp]
command=/home/xanza/bin/mwarp receive --daemon --state /home/xanza/.config/mwarp/vps.state --out /home/xanza/downloads
directory=/home/xanza
autostart=true
autorestart=true
stopsignal=INT
redirect_stderr=true
stdout_logfile=/home/xanza/logs/mwarp.out.log
```

For cron-style invocation, omit `--daemon` and pass the same `--state FILE`; each run serves one batch with the stable hash and exits. Use a lock (for example `flock -n`) if cron invocations can overlap, because the port can only be bound by one receiver. For an always-on receiver, use Supervisor/systemd/OpenRC rather than cron.

## Folder structure

`--out` is optional. Without it, files land relative to the directory where `mwarp receive` was run. `--out DIR` only changes that base directory.

Sender arguments keep their names and relative locations. A relative file argument `sub/report.pdf` arrives as `<receive-cwd>/sub/report.pdf`, with parent directories created automatically. Relative directory arguments preserve their folder path and everything inside them (`mwarp send <hash> data/photos/` → `<receive-cwd>/data/photos/...`, including subdirectories). Absolute arguments contribute only their basename. Multiple files and directories can be mixed in one command. `mwarp send <hash> .` sends the current directory's contents directly into the receiver's output directory.

Empty files are supported. Duplicate output relative paths are rejected.

## How it works

1. The receiver binds a TCP listener, generates a random 128-bit token, detects its public host, and prints the compact transfer hash. No outbound connection or third-party relay is needed for the transfer.
2. The sender decodes the hash, resolves the host, and opens `CONNECTIONS` TCP connections to the receiver. Connections are opened sequentially, then each connection is served by its own thread.
3. On every connection both sides perform an X25519 key exchange with a protocol magic header. The shared secret and token are expanded with HKDF-SHA256 into **two separate keys per connection**: one for sender→receiver data and one for receiver→sender control. Each direction has its own nonce counter, so the two directions never reuse a ChaCha20-Poly1305 key/nonce pair. A wrong token fails authentication.
4. The receiver authenticates every connection by fetching and comparing the manifest (relative paths and sizes). Paths are validated against absolute paths, `..`, separators, drive prefixes, and NUL bytes; duplicate relative paths are rejected. Malformed, silent, or wrong-token connections are closed and ignored; the listener continues waiting for a valid sender. Handshakes have a 15-second watchdog timeout.
5. The receiver prepares `.mwarp-part` and `.mwarp-part.sha` files, computes the bitmap of verified chunks (for `--resume`), and creates one shared work queue. Receiver workers pull batches of up to 16 pending chunks (1 MiB) from the queue and ask their sender connection to return exactly those chunks. Fast connections keep pulling; no connection is assigned a fixed stripe. This removes static-striping tail stragglers.
6. The sender reads files with positional reads and sends, for each requested chunk, a 44-byte header (global chunk index, length, SHA-256 digest) followed by the chunk bytes, encrypted with ChaCha20-Poly1305. The receiver derives the expected file and offset from the global index and verifies the length and SHA-256 digest before writing. A hash mismatch is an error.
7. Every connection has an 8-second stall watchdog. If a connection stops making progress, the receiver closes/cancels it, puts that worker's unfinished chunks back in the shared queue, and healthy connections finish them. The stalled sender connection is also closed by its watchdog. The sender treats the transfer as complete once a healthy connection receives the receiver's end message, even if a stalled connection reported an error during teardown.
8. The receiver writes chunks positionally and records each accepted chunk's digest in the `.sha` sidecar. Each connection worker caches its open part and hash file handles, avoiding open/close overhead on every 64 KiB chunk. After all workers finish, every chunk must be complete and every part file must have the exact manifest size; parts are then renamed atomically to final names and sidecars deleted.

## Reliability and resume

- TCP provides reliable transport; there is no custom UDP ARQ and no `UdpTransferTimeout`.
- `--resume` hashes every full 64 KiB chunk in `<name>.mwarp-part` against `<name>.mwarp-part.sha`, truncates to the last verified chunk boundary, and leaves those verified chunks out of the work queue. A partial or corrupt chunk and its sidecar entry are discarded. Final renamed files are not reused as resume state; only `.mwarp-part` chunks are.
- If a sidecar is missing but a part file exists, the part is truncated to zero. If a part is missing but a stale sidecar exists, the sidecar is truncated to zero. This prevents stale tails from corrupting a later resume.
- If a single connection stalls, the transfer recovers automatically by requeuing its unfinished chunks on healthy connections. If all connections fail or a hash mismatch is detected, the receiver fails the batch, keeps the verified part prefix, and exits non-zero (or in daemon mode waits for the next sender). Re-run `mwarp receive --resume --out DIR` and send again to continue.
- `Ctrl+C` / `SIGTERM` exits immediately on all platforms (Linux `exit_group`, macOS `_exit`, Windows `RtlExitUserProcess`), preserving completed part chunks for resume.
- The receiver updates one progress line in place once per second:
  `progress: <received>/<total> MiB (<pct>%) <speed> MiB/s`. The sender prints `transfer complete` after the receiver confirms all chunks are complete.

## Security model

- File contents, filenames, and manifests are encrypted and authenticated with ChaCha20-Poly1305. Each connection uses ephemeral X25519 keys for forward secrecy; secret keys and shared secrets are zeroed after use. Keys are not reused across connections or directions.
- The receiver verifies every chunk with the sender's SHA-256 digest before writing it. The digest is carried inside the encrypted stream.
- The 128-bit transfer token is the capability to join. It is embedded in the transfer hash and must be treated as a secret; send the hash over a channel at least as private as the files.
- A `--daemon` receiver keeps the same token in its state file across restarts so `--id` pins remain valid. Anyone with that hash can send files to the daemon whenever it is running, so protect the state file and pin file (`0600` on POSIX) and use `--reset` to rotate the identity.
- The receiver listens on a public TCP port. A scanner can open a connection but cannot authenticate without the token; silent or malformed connections are timed out/closed and do not abort the listener. The transfer token is never sent in plaintext.
- There is no external metadata leak to a tracker or DHT. If automatic public address lookup is needed, the receiver contacts an HTTPS IP-echo service with its public IP query only; no file names, contents, or token are sent. Use `--host` or a host with a public local interface to avoid this lookup entirely.

## Platform support

Verified cross-compilation with Zig 0.16.0 for:

- Windows 7/10/11 x86 and x86_64 (`x86-windows.win7-gnu`, `x86_64-windows.win7-gnu`; Windows 10/11 also build with `x86_64-windows.win10_cu-gnu`)
- Linux x86 and x86_64 static (`x86-linux-musl`, `x86_64-linux-musl`; glibc targets also work)
- macOS x86_64 and arm64 (`x86_64-macos-none`, `aarch64-macos-none`)

## Limitations

- The sender must be able to reach the receiver's listening TCP port. This is the intended direction for a PC behind NAT connecting to a public VPS. No home-router port forwarding or relay is required. The receiving endpoint must allow inbound TCP on the chosen port.
- High connection counts (`--connections 32`) open that many sockets and worker threads on each side. Workers use explicit bounded stacks so 32 connections stay lightweight on both Windows and Linux.
- Automatic host detection chooses a public local interface or asks an HTTPS echo service. If neither works (restricted network or ambiguous interface), pass `--host HOST` once; no IP is normally needed.
- There is no NAT traversal, UDP hole punching, tracker, DHT, relay, or seeding/swarm mode.
- `--resume` state uses full 64 KiB chunk boundaries; a completed final file is replaced by a new transfer, not reused.
- Connections are not automatically re-established mid-transfer. Re-run the receiver with `--resume` after a failure.
- Without `--daemon` the listener handles one transfer batch and exits. `--daemon` handles batches sequentially until stopped.

## Build & test

```sh
zvm use 0.16.0
zig build
zig build test
zig build -Dversion=0.16
zig build -Dtarget=x86_64-linux-musl
zig build -Dtarget=x86_64-windows.win7-gnu
zig build -Dtarget=aarch64-macos-none
```
