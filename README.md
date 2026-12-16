# tinyssh

A minimal, panic-free SSHv2 **server** library for interactive shell access,
built to be embedded (for example in a Linux distribution's init). It
implements the subset of RFC 4253, RFC 4252 and RFC 4254 with a fixed set of
algorithms: a post-quantum key exchange with one fallback, and one of
everything else.

| Purpose          | Algorithm                                                  |
|------------------|------------------------------------------------------------|
| Key exchange     | `mlkem768x25519-sha256` (post-quantum) or `ecdh-sha2-nistp384` (plus OpenSSH strict KEX) |
| Host / user keys | `ecdsa-sha2-nistp384`                                      |
| Cipher + MAC     | `aes128-gcm@openssh.com` (no separate MAC is advertised)   |
| Compression      | `none`                                                     |

The first method on the client's list that tinyssh supports wins (RFC 4253).
OpenSSH 9.9 and later prefer `mlkem768x25519-sha256` by default. A client
that lists `ecdh-sha2-nistp384` first uses it even if it offers both.

`mlkem768x25519-sha256` (draft-ietf-sshm-mlkem-hybrid-kex) combines ML-KEM-768
(FIPS 203) with X25519 to protect recorded sessions against decryption by a
future quantum computer. Host and user keys are not post-quantum:
they authenticate a connection when it is made, which a later quantum
computer does not undo.

tinyssh accepts only P-384 for standalone ECDH and for host and user keys.
It does not offer P-256, standalone X25519 or Ed25519. X25519 is used only
in the hybrid, where the shared secret combines its result with ML-KEM's.

Supported: `publickey` authentication (query and signed forms), one `session`
channel at a time with `pty-req`, `shell`, `exec`, `window-change` and
`exit-status`, window flow control, and rekeying in both directions.

Requires x86-64 with AVX2, AES-NI, PCLMULQDQ, VAES and VPCLMULQDQ (AMD Zen 3+,
Intel Ice Lake+). tinyssh is compiled for exactly that, with no run-time check
or fallback, and with the formally verified (fiat-crypto) field arithmetic of
the `p384` and `curve25519-dalek` crates, which a `--cfg` flag each selects
instead of their defaults. It refuses to build without these flags. This
repository's `.cargo/config.toml` sets them; a program that depends on tinyssh
needs the same flags, for example:

```sh
RUSTFLAGS='-C target-cpu=x86-64-v3 -C target-feature=+aes,+pclmulqdq,+vaes,+vpclmulqdq --cfg p384_backend="fiat" --cfg curve25519_dalek_backend="fiat"' cargo build --release
```

Not supported, by design: passwords and other auth methods, port/agent/X11
forwarding, subsystems (so modern `scp` needs `scp -O`; SFTP is unavailable),
more than one simultaneous channel, terminal modes from `pty-req` (the pty's
defaults are used), and key files: tinyssh handles raw P-384 values and binary
SSH public key blobs, leaving text formats and storage to the embedding program.

## Properties

* **Sans-IO core.** `Connection` is a state machine over byte buffers;
  `serve`/`serve_connection` drive it with tokio and a pseudo-terminal
  (Linux `/dev/ptmx`, Windows ConPTY) or pipes.
* **No steady-state allocation.** Each connection gets one `Arena` (receive,
  send, deferred-reply and stdin buffers). Packets are decrypted and parsed in
  place; replies are built and encrypted in place. Once a session is running,
  neither the protocol core (including rekeys) nor the tokio driver allocates.
* **Panic-free.** Library code is linted with `clippy::indexing_slicing`,
  `arithmetic_side_effects`, `unwrap_used`, `expect_used`, `panic` and friends
  denied. Malformed input becomes an `Error` plus `SSH_MSG_DISCONNECT`.
* **Simple ownership.** No `Arc`, `Rc`, `RefCell` or locks. One task owns a
  connection and its process; the `Config` is shared by reference.
* **Bounded.** Fixed buffers, a capped number of replies queued during key
  exchange, `max_connections`, `max_auth_attempts` and `login_timeout`. TCP
  keepalive detects vanished clients without expiring idle shells.
* **Five direct dependencies.** `tokio` and its `socket2` dependency for TCP
  keepalive; RustCrypto's `p384` for P-384 (pure Rust,
  about 35 crates with its own dependencies); and `libcrux-ml-kem` and
  `curve25519-dalek` for the hybrid key exchange (pure Rust, about ten more
  crates). `Cargo.lock` also names what libcrux uses to verify and test
  itself (behind `cfg(hax)` and the like), none of which is ever built. The
  SSH wire encoding, AES-GCM, SHA-256 and SHA-384 are written here, and OS
  randomness, PTYs and ConPTY use small FFI declarations against libraries
  `std` already links.
* **AVX2 crypto.** AES-128-GCM uses the 256-bit VAES and VPCLMULQDQ
  instructions (`src/cipher/vaes.rs`), about 2.5x faster than the `aes-gcm`
  crate here, whose GHASH has no 256-bit backend and whose CPU detection
  mistakes VAES for an AVX-512 feature.
* **P-384** (`src/kex/ecdh.rs`, `src/keys.rs`). The `ecdh-sha2-nistp384`
  key exchange and the signatures
  use the `p384` crate with its fiat-crypto field and scalar arithmetic,
  which is generated together with machine-checked proofs of its
  correctness. Multiplication by a secret scalar runs in constant time,
  multiples of the generator (ephemeral keys, signatures) use a table that is
  built on first use, and ECDSA nonces are deterministic (RFC 6979). The
  client's public values must be uncompressed points on the curve, and the r
  and s of a signature must be minimal `mpint`s below the group order; either
  value of s is accepted, as OpenSSH does not normalize it. SHA-384 is plain
  scalar code (`src/sha384.rs`). None of it allocates.
* **Post-quantum key exchange** (`src/kex/hybrid.rs`). ML-KEM-768 is
  `libcrux-ml-kem`, whose portable and AVX2 code is formally verified (with
  hax and F*) and which OpenSSH uses as well, translated to C; it picks its
  AVX2 code at run time. X25519 is `curve25519-dalek` with its fiat-crypto
  field arithmetic, generated and proved like that of P-384. The client's
  ML-KEM key must pass the check of FIPS 203 (every coefficient below the
  modulus), and X25519 public keys of small order are refused. The shared
  secret is the SHA-256 hash of ML-KEM's and X25519's, and goes into the
  exchange hash and the key derivation as a `string`. The server's ML-KEM
  ciphertext and X25519 key are made from fresh OS randomness for every
  exchange. SHA-256 is plain scalar code (`src/sha256.rs`). None of it
  allocates.

  On Zen 3 (a Threadripper PRO 5955WX at 4.5 GHz), the server's share of a
  login:

  | Operation | Time |
  |---|---|
  | Key exchange, `mlkem768x25519-sha256` (ciphertext, X25519 key and shared secret) | 70 µs |
  | Key exchange, `ecdh-sha2-nistp384` (ephemeral key and shared secret) | 580 µs |
  | Host key signature | 180 µs |
  | User signature check (decoding the key first) | 480 µs |

  That is about 0.7 ms per login with the hybrid key exchange and 1.2 ms
  with P-384's.
* **Batched I/O.** Process output is read up to 128 KiB at a time, sent as
  several packets in one write, and session pipes are enlarged to 1 MiB.

## Usage

```rust
// private_key: [u8; 48] and admin_key: [u8; 97], stored however the embedding
// program likes.
let host_key = tinyssh::HostKey::from_bytes(&private_key).ok_or("invalid host key")?;
let admin = tinyssh::PublicKey::from_bytes(&admin_key).ok_or("invalid public key")?;
let keys = tinyssh::AuthorizedKeys::from(vec![admin]);
let mut config = tinyssh::Config::new(host_key, keys);
config.rekey_limit = 1 << 30; // defaults: 4 GiB, 2 MiB window, 6 auth attempts, 60 s login
let config: &'static tinyssh::Config = Box::leak(Box::new(config));
let listener = tokio::net::TcpListener::bind("0.0.0.0:22").await?;
tinyssh::serve(listener, config).await // never returns
```

A private key is a big-endian integer below the group order, as in an
OpenSSH `ecdsa-sha2-nistp384` private key file; a public key is a 97-byte
uncompressed point (0x04, then x and y). `HostKey::from_bytes` and
`PublicKey::from_bytes` return `None` for values that are not valid keys.
`HostKey::generate()` creates a host key from OS randomness; `to_bytes()`
returns the 48 bytes to store. For an OpenSSH `.pub` or `authorized_keys`
entry, base64-decode the key field and pass the bytes to `PublicKey::from_blob`.
`PublicKey::blob()` returns those same bytes, the input to SHA-256 for an
OpenSSH fingerprint.

`Config::authorizer` accepts anything implementing `Authorizer`,
including closures `Fn(&str, &PublicKey) -> bool`; `AuthorizedKeys` is a
plain list of keys allowed for every user. On Linux, `Config::launcher`
likewise accepts a `Launcher`, including closures
`Fn(&SpawnRequest) -> io::Result<Launch>`, to start sessions the embedding
program's way (see [Processes](#processes)).

In a custom accept loop, call `config.admit()` before spawning a task. Close
the connection on `None`; otherwise keep the returned `Admission` until the
connection ends. This shares `max_connections` with `serve`. Neither
`serve_connection` nor `Connection::new` reserves a slot on its own.

`serve_connection` calls `configure_stream(&stream)` to set `TCP_NODELAY` and
enable TCP keepalive (after 60 seconds idle, three probes 10 seconds apart).
To run your own event loop, call `configure_stream` on the accepted tokio
stream and use `Arena`, `Connection` and `Event` directly:
copy socket input into `read_buf()`, call `poll()` until it returns `None`,
write `write_buf()` to the socket, and move session data with `stdin()`,
`output()` and `exited()`.

### Processes

* **Linux, as root:** the requested user is looked up in `/etc/passwd`, its
  groups in `/etc/group`; the shell runs with those credentials, in a new
  session with the pty as controlling terminal, as a login shell (`-sh`).
* **Linux, unprivileged:** the shell runs as the server's own user.
* **Linux, with a launcher:** `Config::launcher` replaces both of the above.
  It returns the `std::process::Command` to run (program, arguments,
  environment, working directory and credentials, for example through
  `CommandExt::uid` or a `pre_exec` hook); tinyssh connects it to the
  terminal or to pipes, sets `TERM`, makes it a session leader with the
  terminal as its controlling terminal (in a `pre_exec` hook that runs after
  the command's), and gives the terminal to `Launch::terminal_owner`. An init
  can run sessions as the accounts of its own configuration this way, with
  no `/etc/passwd` entries.
* **Windows:** the shell (`Config::shell` or `%COMSPEC%`) runs as the server's
  own account, in a ConPTY when a terminal was requested and with pipes
  otherwise. `exec` commands run as `cmd.exe /s /c "<command>"`, so quoted
  program paths survive CMD's quote handling; other shells get `-c` and the
  command quoted as one argument.

Terminal dimensions of zero are unspecified (RFC 4254): a ConPTY then starts
at 80x24, and a `window-change` keeps the current value of a zero field.
Process output is read one chunk ahead of the client's window, so the end of
a session (EOF, `exit-status`, close) is reported even while the window is
full.

When a client disconnects or closes the session before it is over, the
process group receives `SIGHUP` (and `SIGCONT`), even if the shell has
already exited: the shell is not reaped until then, so the group's ID cannot
have been reused. A session that runs to completion (the shell exited and
its output was sent) signals nothing, so a job that let go of the session's
output (`cmd > log 2>&1 &`) keeps running, as with OpenSSH. tinyssh reaps
its session processes itself, by PID; a host program that also reaps children
it did not start (`waitpid(-1)`, as an init running as PID 1 does for orphans)
takes their exit status (the client then sees 255), and tinyssh no longer
signals a group it cannot be sure is still the session's. On Windows every
session runs in its own job object, and the whole job (including anything
the shell started) is terminated when the session ends.

### Example daemon

The daemon stores keys as hex: the host key file holds the 48-byte private
key (generated on first start; a host key file from before P-384, which held
a 32-byte Ed25519 seed, is refused and can be deleted to generate a new key),
and the authorized keys file holds one 97-byte public key per line. The raw
key of an OpenSSH `ecdsa-sha2-nistp384` `.pub` file, as made by
`ssh-keygen -t ecdsa -b 384`, is the end of its base64 blob:

```sh
cut -d' ' -f2 ~/.ssh/id_ecdsa.pub | base64 -d | tail -c 97 | od -An -tx1 | tr -d ' \n' > keys
cargo run --release --example tinysshd -- --listen 0.0.0.0:2222 \
    --host-key ./host_key --authorized-keys ./keys
ssh -p 2222 localhost
```

`ssh -v` shows the negotiated method as `kex: algorithm`. OpenSSH 10.1 and
later warn about a non-post-quantum key exchange when P-384 is selected,
but not when `mlkem768x25519-sha256` is selected.

Every commit to `main` that passes CI is published as a GitHub release with
static `tinysshd` binaries for x86-64 Linux (musl) and Windows, their debug
information in separate files that debuggers find next to the binaries (a
`.dbg` file with the Linux binary's DWARF, and the Windows `.pdb`), and
`SHA256SUMS`. They are built with `cargo build --profile dist --example
tinysshd`, a release build with full debug information.

## Testing

```sh
cargo test             # everything; OpenSSH interop tests skip if ssh is absent
cargo clippy --all-targets
cargo clippy --target x86_64-pc-windows-msvc
taskset -c 2 cargo test --release --lib -- --ignored --nocapture bench   # key exchange, P-384 and AES-GCM timings
```

CI (`.github/workflows/ci.yml`) runs clippy and the tests on Linux and
Windows, and the tests again as release builds for the published binaries'
targets.

* `src/tests/` drives the server with an in-memory client that reuses the
  transport code: full sessions with either key exchange method, the
  client's choice between them, server- and client-initiated rekeys (down to
  one exchange per packet; at most four before authentication; with a
  change of method; beside a full send buffer), replies deferred during key
  exchange, window violations, tampered packets, strict KEX, right and wrong
  KEX guesses, key exchange values that are invalid, of the wrong length or
  out of place, auth limits,
  clients that offer only other key exchanges or host key types and user
  keys of other types (P-256 and Ed25519 included), and the wire codec
  against the RFC 4251 examples. The
  same client also runs over TCP against the real driver
  and processes, checking that a session's end is reported while the window
  is closed, that input stops when the shell exits, that closing a session
  hangs up the jobs its shell left behind and reaps the shell, that a
  session that runs to completion leaves its jobs alone, and that a
  launcher's process gets its environment and working directory, leads its
  session with the terminal as its controlling terminal, and reports a
  failed launch. `tests/driver.rs`
  checks TCP keepalive, the login timeout (also against a client flooding a
  current-thread runtime) and the connection limit shared with custom drivers.
* `src/cipher/` checks the VAES AES-GCM against the GCM specification's test
  vectors and against the `aes-gcm` crate (a dev-dependency) for every length
  up to 600 bytes and larger
  ones, including rejection of tampered tags, ciphertext and associated data.
  `src/sha256.rs` and `src/sha384.rs` check SHA-256 and SHA-384 against the
  FIPS 180-4 examples and against the `sha2` crate (a dev-dependency) for
  every length up to 300 bytes, split at every point.
* `src/kex/hybrid.rs` checks ML-KEM-768 against another implementation of
  FIPS 203, Go's `crypto/mlkem`: the hash of 10 000 rounds of key
  generation, encapsulation and decapsulation of an invalid ciphertext, with
  inputs from a fixed SHAKE-128 stream, is the one in Go's tests. X25519 is
  checked against the RFC 7748 vectors. It also checks that
  both sides agree on a shared secret that is the SHA-256 hash (from `sha2`)
  of ML-KEM's and X25519's, and that ML-KEM keys with a coefficient that is
  not below the modulus and X25519 public keys of small order are refused.
  `src/kex.rs` checks the end of the exchange hash and the key derivation
  of both methods against `sha2`.
* `src/keys.rs` and `src/kex/ecdh.rs` check P-384 against the RFC 6979 vectors
  (the keys and deterministic ECDSA signatures with SHA-384, byte for byte in
  SSH encoding) and the RFC 5903 ECDH vector, and check the OpenSSH encodings
  of keys and signatures. They also check that the server refuses points that
  are not on the curve or are compressed, keys that are out of range, tampered
  signatures, and an r or s that is zero, not below the group order, negative,
  or not minimally encoded.
* `steady_state_does_not_allocate` (debug builds) counts allocations while
  megabytes stream through the core with dozens of rekeys, once with each
  key exchange method.
* `tests/driver_alloc.rs` (debug builds) counts allocations on every thread
  but the client's (the server's runtime thread and the threads that report
  I/O completions to it) while OpenSSH streams 64 MiB through a binary echo
  process after 16 MiB of warm-up, with rekeys from both sides. On Windows
  the echo pauses after each MiB, so that writes to it have to wait.
* `tests/openssh.rs` runs the system `ssh` client against the server: exec,
  stderr and exit codes, the first common key exchange method with the
  client's defaults and explicit lists, no post-quantum warning with the
  hybrid, rejected keys (an unauthorized P-384 key, and P-256 and Ed25519
  keys), 12 MiB round trips with client- and server-initiated rekeys for
  each method, a 40 MB download, and an interactive pty session.
