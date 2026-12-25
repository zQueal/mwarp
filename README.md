# mwarp

Direct encrypted file transfer over parallel TCP connections.

The receiver runs on a reachable host (for example a VPS). It listens and prints a transfer code. The sender runs on the local machine, dials out to the receiver using that code, and pushes the files. There is no tracker, no DHT, no UDP hole punching, and no relay. The only network path is the direct TCP connection from the sender to the receiver.

Built with **Zig 0.16.0**, stdlib only (zero dependencies).

## Usage

```sh
# Receiver (VPS): listen on a TCP port and print a transfer code
mwarp get --listen --host 185.44.65.192 --port 9348 --out ./downloads

# Sender (local PC): connect outbound and send files or directories
mwarp send 'mwarp:185.44.65.192:9348:xxxxxxxx-xxxxxxxx-xxxxxxxx-xxxxxxxx:4' file.zip folder/
```

`--host` is the hostname or IP address the sender should connect to. It can be a DNS name (`xno.one`), an IPv4 address, or an IPv6 address (`::1`). The receiver listens on `0.0.0.0` by default; use `--bind` to choose a local address. If `--bind` is a specific non-wildcard address and `--host` is omitted, the ticket uses the bind address. A wildcard bind without `--host` produces a local-only ticket and prints a warning.

Options for `mwarp get --listen`:

| Flag | Meaning |
| --- | --- |
| `--listen` | Receive one transfer batch by listening for the sender. Required. |
| `--host HOST` | Address (name or IP) printed in the transfer code for the sender to connect to. |
| `--bind ADDR` | Local listen address. Default `0.0.0.0`. |
| `--port N` | TCP listen port. Default `9348`. `0` chooses an ephemeral port. |
| `--connections N` | Number of parallel TCP connections to use. `1`–`32`, default `4`. Encoded in the transfer code. |
| `--out DIR` | Existing directory to write received files into. Default `.`. |
| `--resume` | Verify and keep completed 64 KiB chunks from existing `.mwarp-part` files. |

Other commands:

- `mwarp --version` / `mwarp -V`: print the version.
- `mwarp send <transfer-code> <file-or-dir>...`: connect to the receiver and send the listed files and directories. All connections, manifests, paths, and chunks are authenticated and encrypted.

The transfer code is a single copyable string:

```text
mwarp:HOST:PORT:TOKEN:CONNECTIONS
```

Example: `mwarp:185.44.65.192:9348:dd4799a9-c8e5f239-592e966f-b479a83f:4`. IPv6 literals are bracketed, for example `mwarp:[::1]:9348:...:4`. Treat the code as a secret: the 128-bit random token inside it is the transfer key material. Both sides must run this version; the protocol is not compatible with the old tracker/UDP releases.

## Folder structure

File arguments land directly in the receiver's output directory (`file.zip` → `./file.zip`). Directory arguments preserve the folder itself and everything inside it (`mwarp send <code> photos/` → `./photos/...`, including subdirectories). Multiple files and directories can be mixed in one command. `mwarp send <code> .` sends the current directory's contents directly into the receiver's output directory.

Empty files are supported. Duplicate output relative paths are rejected.

## How it works

1. The receiver binds a TCP listener, generates a random 128-bit token, and prints the transfer code. No outbound connection or third-party service is needed.
2. The sender resolves the host from the code and opens `CONNECTIONS` TCP connections to the receiver. Connections are opened sequentially (avoids a Zig 0.16 Windows concurrent-connect issue), then each connection is served by its own thread.
3. On every connection both sides perform an X25519 key exchange with a protocol magic header. The shared secret and token are expanded with HKDF-SHA256 into **two separate keys per connection**: one for sender→receiver data and one for receiver→sender control. Each direction has its own nonce counter, so the two directions never reuse a ChaCha20-Poly1305 key/nonce pair. A wrong token fails authentication, not silently falls back.
4. The receiver first authenticates one connection and fetches the manifest (relative paths and sizes), then verifies the manifest on every other connection. Paths are validated against absolute paths, `..`, separators, drive prefixes, and NUL bytes; duplicate relative paths are rejected. A malformed, silent, or wrong-token connection is closed and the listener waits for a valid sender. Handshakes have a 15-second watchdog timeout.
5. The receiver prepares `.mwarp-part` and `.mwarp-part.sha` files, computes the chunk bitmap of verified chunks (for `--resume`), and sends a request on each connection. Global 64 KiB chunks are striped across the connections: connection `i` serves chunks `g` where `g % N == i`. Each connection is a reliable TCP stream, so the kernel handles retransmission, congestion control, ordering, and large transfer windows.
6. The sender reads files with positional reads and sends, for each assigned chunk, a 48-byte header (`file_idx`, `offset`, `len`, SHA-256 digest) followed by the chunk bytes, encrypted with ChaCha20-Poly1305. The receiver checks that the header matches the exact expected chunk from the manifest and verifies the SHA-256 digest before writing the data. A hash mismatch aborts the transfer and leaves the unverified chunk out of the verified prefix.
7. The receiver writes chunks positionally and records each accepted chunk's digest in the `.sha` sidecar. Each connection worker caches its open part and hash file handles, avoiding open/close overhead on every 64 KiB chunk. After all workers finish, every chunk must be marked complete and every part file must have the exact manifest size; parts are then renamed atomically to their final names and sidecars deleted.

## Reliability and resume

- TCP provides reliable transport; there is no custom UDP ARQ and no `UdpTransferTimeout`.
- `--resume` hashes every full 64 KiB chunk in `<name>.mwarp-part` against `<name>.mwarp-part.sha`, truncates to the last verified chunk boundary, and skips those chunks via a compact bitset request. A partial or corrupt chunk and its sidecar entry are discarded. Final renamed files are not reused as resume state; only `.mwarp-part` chunks are.
- If a sidecar is missing but a part file exists, the part is truncated to zero. If a part is missing but a stale sidecar exists, the sidecar is truncated to zero. This prevents stale tails from corrupting a later resume.
- Any failed connection or hash mismatch makes the receiver exit non-zero and keeps the verified part prefix. Re-run the receiver with `--resume` and a new transfer code to continue.
- `Ctrl+C` / `SIGTERM` exits immediately on all platforms (Linux `exit_group`, macOS `_exit`, Windows `RtlExitUserProcess`), preserving completed part chunks for resume.
- The receiver updates one progress line in place once per second:
  `progress: <received>/<total> MiB (<pct>%) <speed> MiB/s`. The sender prints `transfer complete` only after its connections have finished serving their assigned chunks.

## Security model

- File contents, filenames, and manifests are encrypted and authenticated with ChaCha20-Poly1305. Each connection uses ephemeral X25519 keys for forward secrecy; secret keys and shared secrets are zeroed after use. Keys are not reused across connections or directions.
- The receiver verifies every chunk with the sender's SHA-256 digest before writing it. The digest is carried inside the encrypted stream.
- The 128-bit transfer token is the capability to join. It is printed as part of the transfer code and must be treated as a secret; send the code over a channel at least as private as the files.
- The receiver listens on a public TCP port. A scanner can open a connection but cannot authenticate without the token; silent or malformed connections are timed out/closed and do not abort the listener. The transfer token is never sent in plaintext.
- There is no external metadata leak to a tracker or DHT. The receiver's public endpoint is visible to peers that can reach the port, and the TCP connection metadata is visible to the network.

## Platform support

Verified cross-compilation with Zig 0.16.0 for:

- Windows 7/10/11 x86 and x86_64 (`x86-windows.win7-gnu`, `x86_64-windows.win7-gnu`; Windows 10/11 also build with `x86_64-windows.win10_cu-gnu`)
- Linux x86 and x86_64 static (`x86-linux-musl`, `x86_64-linux-musl`; glibc targets also work)
- macOS x86_64 and arm64 (`x86_64-macos-none`, `aarch64-macos-none`)

## Limitations

- The sender must be able to reach the receiver's listening TCP port. This is the intended reverse direction for a PC behind NAT connecting to a public VPS. No home-router port forwarding or relay is required. The VPS/endpoint must allow inbound TCP on the chosen port.
- There is no NAT traversal, UDP hole punching, tracker, DHT, relay, or seeding/swarm mode. Those were removed because they cannot guarantee direct connectivity and added unreliable custom transport code.
- `--resume` state uses full 64 KiB chunk boundaries; a completed final file is replaced by a new transfer, not reused.
- Connections are not automatically re-established mid-transfer. Re-run the receiver with `--resume` after a failure.

## Build & test

```sh
zvm use 0.16.0
zig build
zig build test
zig build -Dversion=0.13
zig build -Dtarget=x86_64-linux-musl
zig build -Dtarget=x86_64-windows.win7-gnu
zig build -Dtarget=aarch64-macos-none
```
