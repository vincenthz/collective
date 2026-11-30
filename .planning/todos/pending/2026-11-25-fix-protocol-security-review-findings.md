---
created: 2026-11-25T09:52:00.162Z
title: Fix protocol security review findings
area: security
files:
  - crates/collective-relay/src/lib.rs:1285
  - crates/collective/src/core.rs:721-781
  - crates/collective/src/core.rs:1337-1358
  - crates/collective/src/session.rs:425-486
  - crates/collective/src/stream.rs:200-240
  - crates/collective/src/wire.rs:89-135
  - crates/collective/src/cert.rs:458-493
  - crates/collective/src/cert.rs:548
  - crates/collective-node/src/node.rs:878-897
  - PROTOCOL.md:82-117
  - PROTOCOL.md:180-189
  - PROTOCOL.md:248-265
---

## Problem

A full security review of the protocol (spec + implementation, 2026-11-25) found
the cryptography and authorization core sound — no bypasses or injection paths —
but a set of availability (DoS / memory exhaustion) issues and spec gaps. All
implementation findings were verified in source at the line references above.
Ranked list:

1. **Relay lockout** — `collective-relay/src/lib.rs:1285`: `conns.len() >=
   MAX_SESSIONS (10_000)` silently refuses new inits; garbage sessions live 10 s
   (`lib.rs:1432-1438`), so ~1k unauthenticated 105-byte datagrams/sec lock out
   every member permanently. No per-source rate limit, no cookies.
2. **Unverified-peer memory exhaustion on members** — frames are processed
   before the cert check, within the 5 s `HELLO_WITHIN` window
   (`core.rs:1450-1455`):
   - unbounded session creation (`core.rs:721-781`); `INIT_RATE = 8`/s is keyed
     by peer static key (`core.rs:736-746`), defeated by key rotation; no
     member-side `MAX_SESSIONS`;
   - `peers` map entries never removed (`core.rs:735`, `drop_conn` at
     `core.rs:1337-1361` only clears `p.session`);
   - `peer_streams_seen` inserted *before* the `MAX_PEER_STREAMS = 1024` cap
     check and never pruned (`session.rs:472`);
   - `responses: VecDeque` uncapped — one path_challenge queued per frame, one
     drained per packet (`session.rs:441`);
   - `paths: Vec` uncapped — spoofed-source challenges create unbounded
     PeerReflexive paths (`session.rs:443-450`).
3. **Stream chunk-count amplification** — `stream.rs:200-240`: `pending:
   BTreeMap<u64, Vec<u8>>` bounded by the 1 MiB byte window, not entry count;
   1-byte chunks at gapped offsets → ~512 K heap allocations per stream × 1024
   streams. Defeats the intent of PROTOCOL.md:262.
4. **No stream-count credit (spec gap)** — PROTOCOL.md has no MAX_STREAMS
   equivalent; only per-stream windows ("connection-level flow control" is
   listed as not-done). A valid client can open unbounded streams.
5. **Admin-list fork partitions a collective (spec gap, structural)** —
   PROTOCOL.md:82-117: two same-seq lists signed by different admins both
   validate; "another list with the same seq is refused" + peer-to-peer
   propagation in `hello` means first-seen wins and the fork self-perpetuates
   (seq N+1's `prev` hash only matches one side). Needs a deterministic
   tie-break or making the relay the sole orderer.
6. **TCP + receive-size enforcement** — no cap on TCP connections (relay
   `lib.rs:1173-1195`, member `node.rs:878-897`); framed packets up to ~64 KiB
   accepted where PROTOCOL.md:189 fixes 1200/1400; `wire.rs:89-135` enforces no
   packet-size limit on receipt (decrypt allocates attacker-sized buffers,
   `session.rs:337`).
7. **CRL mechanics** — highest-seq-wins lets one admin brick future revocations
   with `seq = u64::MAX`; CRL never pruned; no chunking for 1 MiB control
   messages (`state`/`directory` replies break for large collectives).
8. **Spec silence on established-session re-validation** — cert validity
   (signer on admin list, not expired, not revoked) is defined only at `hello`;
   spec doesn't say sessions are re-checked when a new CRL/admin list/expiry
   arrives mid-session (implementation does cut sessions on CRL — `core.rs:
   1216-1239` — but the doc must say so).
9. **Spec/implementation divergences** — an admin *can* remove itself
   (`cert.rs:460-493` allows a new list excluding the signer; PROTOCOL.md:115-117
   forbids it); certs valid at exactly `expires_ms` (`cert.rs:548` uses `<`);
   no `issued_ms`/`expires_ms` consistency check; equal-`issued_ms` name
   collisions leave duplicate names on members (`core.rs:378-392`).
10. **Multi-cert ambiguity (spec gap)** — multiple valid certs per key possible
    (different role/name); the relay chooses which cert represents a member;
    re-signing on admin removal only covers certs the remover/relay knows
    (out-of-band certs silently die).

## Solution

Work items roughly in order (items 1-3, 6-code, 9 are small fixes; 4, 5, 7,
10 are protocol changes needing spec updates):

1. Per-IP token bucket on answered inits + reserved session slots for
   registered members (relay).
2. Caps + prune-on-close: member `MAX_SESSIONS`, remove empty `peers` entries,
   insert `peer_streams_seen` after the cap check, cap `responses`/`paths`.
3. Cap pending-entry count per stream (e.g. 1024) alongside the byte window.
4. Add a MAX_STREAMS-style stream-count credit frame to the protocol.
5. Decide admin-list fork policy: deterministic tie-break (e.g. lower blake2s
   hash loses) or relay as sole orderer; update PROTOCOL.md.
6. TCP connection cap + idle timeouts; enforce 1200/1400 packet limits on
   receive in `wire.rs`/`parse_packet`.
7. Reject absurd CRL seq jumps; define CRL compaction; chunked control
   messages for large state.
8. Document established-session re-validation on CRL/admin-list/expiry
   changes in PROTOCOL.md.
9. Fix `expires_ms` boundary (`<=`), add `issued_ms`/`expires_ms` consistency
   check, resolve the admin-self-removal spec/code contradiction, tie-break
   equal-`issued_ms` name collisions.
10. Define cert precedence for a key (newest by `issued_ms` with tie-break)
    and one-role-per-key; make re-signed certs deliverable on demand.

Reference: full review in conversation 2026-11-25; positives confirmed (Noise
IK + prologue binding, key confirmation, replay windows, hash-linked admin
chain, handshake-hash-bound admin ops, strict MessagePack parsing, offline
revocation) should be preserved as-is.
