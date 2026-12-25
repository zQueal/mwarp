# mwarp (mini-warp)

Dead simple direct encrypted file transfer over a BitTorrent rendezvous. No central file relay: [PrivTracker](https://privtracker.com) only introduces peers; file bytes go straight from sender to receiver, encrypted end to end. Optional BitTorrent DHT and STUN/ICE handle trackerless discovery and NAT hole punching.

Built with **Zig 0.16.0**, stdlib only (zero dependencies).

## Usage

```sh
mwarp --version
mwarp send file.zip file2.zip
mwarp send folder/
mwarp send --seed folder/
mwarp get  <transfer-code>
mwarp get  --resume --out /path/to/dir <transfer-code>
mwarp get  --seed --out /path/to/dir <transfer-code>
mwarp relay [--port N]
```

Common options (both subcommands):

| Flag | Meaning |
| --- | --- |
| `--seed` | `send`: stay alive serving repeated downloads until killed. `get`: after downloading, stay alive seeding the received files to others using the same code. |
| `--resume` | `get` only: continue interrupted files from `<name>.mwarp-part` files. |
| `--port N` | Bind a fixed TCP listening port (useful with manual port forwarding). |
| `--out DIR` | `get` only: write received files into an existing directory. |
| `--tracker URL` | Use a custom tracker base URL (default `https://privtracker.com`). Must serve `/{room}/announce` with BitTorrent compact-peer responses. |
| `--stun HOST:PORT` | Override the STUN server (default: hardcoded public STUN IPs, no DNS required). |
| `--relay HOST:PORT` | Use a self-hosted `mwarp relay` server for symmetric-NAT peers. |
| `--no-nat`, `--no-dht`, `--no-ice` | Disable automatic NAT port mapping, DHT fallback, or ICE hole punching. |

## Folder structure

File arguments land directly in the receiver's output directory (`file.zip` → `./file.zip`). Directory arguments preserve the **folder itself** and everything inside it (`mwarp send photos/` → `./photos/...` on the receiver, including all subdirectories). Multiple files and directories can be mixed in one command.
`mwarp send .` sends the current directory's contents directly into the receiver's output directory.

## How it works

1. 128 bits of OS randomness produce the transfer code (`XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX`). When STUN succeeds, a masked 6-byte ICE reflexive `IP:port` is appended as a final 12-hex-character group so the receiver punches to the sender's exact UDP mapping even when TCP/HTTP and UDP egress use different public IPs. The code is both the rendezvous capability and part of the key derivation; it is generated fresh per send and never logged.
2. A deterministic 20-byte `info_hash` is derived from the code. Sender announces to `https://privtracker.com/<room>/announce` and listens on a TCP port.
3. Receiver announces with the same code, gets up to 30 peers from the tracker, and connects to the **entire reachable swarm**. The manifest comes from one peer, then all missing 64 KiB chunks are distributed round-robin across every connected peer in parallel; failed chunks are retried on remaining rounds. If the tracker has no peers, it falls back to BitTorrent DHT (`get_peers` against public bootstrap nodes, bounded iterative lookup).
4. Both sides do an ephemeral X25519 key exchange; the session key is `HKDF-SHA256(salt=code, ikm=ECDH)` (forward secrecy). Ephemeral secrets are wiped immediately.
5. Sender streams one encrypted manifest (relative paths and sizes), then the requested 64 KiB chunk frames `[file_idx, offset, len, data]` as ChaCha20-Poly1305 records with monotonic counter nonces, then an end marker. Every byte including filenames is authenticated.
6. Default mode: sender sends `event=stopped` and exits. **No seeding by default.** `--seed` keeps `send` or `get` alive until killed. `Ctrl+C` / `SIGTERM` exits immediately on all platforms (`_exit`/`exit_group`/`RtlExitUserProcess`), since blocking `std.Io` syscalls retry on `EINTR`.
7. Dual-stack IPv4/IPv6 listeners: mwarp announces the same port for both families and parses PrivTracker `peers` and `peers6`. Global IPv6 connects directly with no NAT traversal.
8. NAT traversal: automatic NAT-PMP or UPnP IGD port mapping on startup; UDP hole punching runs first and carries the same encrypted stream over a reliable UDP session (selective-repeat ARQ, 1400-byte payloads, window up to 4096 packets, slow-start congestion window, adaptive RTT-based retransmit timer, duplicate-ACK fast retransmit, delayed ACKs, 4 MiB socket buffers). The send stream is pipelined: encrypted frames are queued up to the congestion window instead of waiting one round trip per frame. Default STUN uses hardcoded IPs (no DNS dependency) and probes two servers to detect symmetric NAT. Punching is bidirectional (full-ICE style): the receiver publishes its reflexive port in the tracker's `-ice` room and punches for several seconds, while the sender polls that room and punches back from its STUN socket, opening restricted-cone NATs on both sides. The receiver learns the sender's actual source mapping from incoming packets (handles symmetric NAT when one peer has a public address). For symmetric NAT without IPv6, both sides can optionally use `--relay HOST:PORT` pointing at a self-hosted `mwarp relay` (sees only ciphertext, IPs, and the token).

## Multiple files and failures

- One TCP (or reliable UDP) connection per chosen peer and one tracker announce for the whole transfer. 1200+ files tested; manifest is ~50 bytes/file (8 MiB cap).
- Receiver writes `<name>.mwarp-part` plus a per-chunk SHA-256 sidecar `<name>.mwarp-part.sha`, and atomically renames on completion. On any error (bad AEAD tag, disconnect, read/write failure), completed files stay and partial files remain for `--resume`.
- `--resume` sends only chunk indexes already verified in `<name>.mwarp-part` (hashed in `<name>.mwarp-part.sha`); verified chunks are skipped across the swarm and corrupted chunks are re-downloaded. Unrelated files in `--out` are never reported to the sender; already-renamed final files are re-downloaded on resume.
- No general retry between transfers. With `--seed`, simply re-run `mwarp get <code>`; otherwise re-run `mwarp send` (new code).
- Receiver updates one progress line in place once per second during ICE/TCP transfers (carriage return): `progress: <received>/<total> MiB (<pct>%) <speed> MiB/s`.

## Security model

- Confidentiality, integrity, and forward secrecy for file contents and filenames. An attacker needs the code to join the swarm; a recorded stream cannot be decrypted later even if the code leaks, because ephemeral X25519 keys are discarded.
- Open source by design: the code is a fresh random per-transfer capability, not a secret in the source. Pass it over a channel at least as private as the files. Never log it.
- PrivTracker and DHT bootstrap nodes see IPs, room/info hashes, and timing, but never file contents. Hiding IP metadata requires Tor/proxy (not implemented).
- A malicious tracker can deny service or log metadata, but cannot decrypt transfers without the code.
- `--seed` publishes the code for the process lifetime; use it only for non-sensitive files when sharing openly.
- `get --seed` re-serves only the files received in that transfer, never other files in `--out`.

## Platform support

Verified cross-compilation on Zig 0.16.0 for:

- Windows 7 (`x86_64-windows.win7-gnu`), Windows 10/11 (`x86_64-windows.win10_cu-gnu`)
- Linux (`x86_64-linux-musl`, `x86-linux-musl` static; `x86_64-linux-gnu` also works)
- macOS (`x86_64-macos-none`, `aarch64-macos-none`)
- 32-bit x86 builds: `x86-windows.win7-gnu` and `x86-linux-musl`. macOS has no 32-bit x86 target; its second architecture is Apple Silicon (`arm64`).

Windows UDP readiness uses Winsock `select` with `WSAStartup`; POSIX uses `poll` with `O_NONBLOCK`. Signal handling uses `SetConsoleCtrlHandler` (Windows) and `SIGINT`/`SIGTERM` (POSIX).

## Limitations

- ICE-lite direct punching works with cone NATs; symmetric NAT without global IPv6 cannot be reached directly and requires `--relay` or manual `--port` forwarding — mwarp detects and reports symmetric NAT. ICE and relay fallback serve one UDP peer per `send` invocation; TCP serves repeated peers under `--seed`.
- Immediate `Ctrl+C` / `SIGTERM` exit means `--seed` does not send `event=stopped` or unmap NAT-PMP on interrupt; PrivTracker expires the peer within 16 minutes and NAT mappings expire by lease.
- DHT uses BEP 5 `get_peers`/`announce_peer` with our own info_hash derivation; other BitTorrent clients cannot participate in a mwarp swarm.
- DHT/STUN require outbound UDP internet access; failures are logged and TCP + PrivTracker continue.
- NAT-PMP mapping refresh occurs on the announcer tick; router UPnP implementations vary.

## Build & test

```sh
zvm use 0.16.0
zig build
zig build test
zig build -Dversion=0.12
zig build -Dtarget=x86_64-windows.win7-gnu
zig build -Dtarget=x86_64-linux-musl
zig build -Dtarget=aarch64-macos-none
```
