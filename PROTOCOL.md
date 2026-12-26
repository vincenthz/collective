# The collective protocol, version 1

A **collective** is a set of services, and the clients that may reach
them, each an identity with its own key. Clients open sessions to
services by their keys: directly when they can (same LAN, a hole punched
through NATs, a mapped port), through the collective's **relay** when
they can't. The relay is also the directory of the services, the keeper
of the admin chain and the revocation list, and the oracle that tells a
member its public address. Everything between a client and a service is
encrypted end to end; the relay only ever forwards ciphertext.

The ideas come from alienation (Noise sessions pinned to keys, structured
control messages and raw data, a relay that forwards ciphertext) and from Tailscale
(endpoint discovery, simultaneous pings, a DERP-like relay that is always
there, sessions that move from the relay to a direct path without the
application noticing).

A relay may serve several collectives, kept apart. An application that
uses collective holds one identity per collective it is in (as a client
or as a service), and keeps it, its membership and its state as it likes:
the library reads and writes no file of its own choosing.

## Suites, keys and names

Every identity key and admin key belongs to one **cryptographic suite**
(identified on the wire by a 1-byte code):

| code | name | transport (peer / relay) | signatures | AEAD | hash |
|---|---|---|---|---|---|
| `1` | `classic25519` | X25519 (`IK` / `XX`) | Ed25519 | ChaChaPoly | BLAKE2s |
| `2` | `classic448` | X448 (`IK` / `XX`) | Ed448 (RFC 8032, empty context) | ChaChaPoly | BLAKE2b |
| `3` | `pq768` | ML-KEM-768 (`pqIK` / `pqXX`) | ML-DSA-65 | ChaChaPoly | BLAKE2b |
| `4` | `pq1024` | ML-KEM-1024 (`pqIK` / `pqXX`) | ML-DSA-87 | ChaChaPoly | BLAKE2b |

ML-DSA signatures use the domain context `"collective mldsa 1"` and
synthetic-hedged signing.

### Tagged public keys and 32-byte identifiers

Public keys are variable-length and always prefixed by their 1-byte
suite code (`suite u8 || raw_public_key`):

- **Identity public key** (`PublicKey`): 33 bytes (`classic25519`), 57
  bytes (`classic448`), 1185 bytes (`pq768`), or 1569 bytes (`pq1024`).
- **Admin public key** (`AdminPublicKey`): 33 bytes (`classic25519`), 58
  bytes (`classic448`), 1953 bytes (`pq768`), or 2593 bytes (`pq1024`).

Because post-quantum public keys are large, every wire handle, human-facing
identifier, directory key, CRL entry, invite and relay address uses a
fixed **32-byte identifier** derived with BLAKE2b-256:

```
KeyId   = blake2b-256("collective key id 1"   || suite || raw_identity_public_key)
AdminId = blake2b-256("collective admin id 1" || suite || raw_admin_public_key)
```

The **collective id** (`CollectiveId`) is the 32-byte `AdminId` of its
first admin, the **founder**: certificates, admin lists, revocation
lists, the relay and every handshake are bound to it. Because
`CollectiveId` is a hash of the founder's signing key, the founder's
full `AdminPublicKey` is carried in memberships, `welcome` messages, and
initial relay requests so any verifier can check
`founder.id() == collective` before validating the admin chain.

A relay derives one transport identity per suite from a single 32-byte
seed and serves all four suites simultaneously on the same port. Each
member pins the relay by the 32-byte `KeyId` of its suite
(`KEY_ID@HOST:PORT`).

Identifiers (`KeyId`, `AdminId`, `CollectiveId`) and invites are written
in base32 (RFC 4648 alphabet, lowercase, no padding) in groups of 5
characters joined by `-`: a 32-byte id is 52 characters, 62 with the
dashes, e.g.
`pggcm-ji7yl-cleyb-gnebx-adcra-dfmul-o22mu-akxjd-unvkc-wq6b5-da`.
Reading ignores case, the dashes and spaces; the unused bits of the last
character must be zero (one text per id). Inside control messages,
identifiers, keys, certificates, admin lists, revocation lists and
signatures are MessagePack binary. In stored files (a membership, a
node's state, the relay's state), they are base64.

A name is 1 to 63 characters of `a-z 0-9 - _ .`, starting with a letter or
a digit. Names are unique among a collective's services, and among its
clients.

## Roles

Each identity is a **client** or a **service**, as its certificate says:

- a client opens sessions (and streams) to services, and takes none;
- a service takes sessions from clients, and opens none: neither to a
  client nor to another service (an application that needs another
  service holds a client identity too).

The directory lists the services only, and the relay forwards only
between a client and a service. Clients and services that open sessions
to each other must share the same transport suite; admin signing suites
are independent of member transport suites.

## Certificates

An identity is a member when it holds a certificate signed by an admin:

```
cert = 0x02                       version
     | collective [32]            the collective id (founder's AdminId)
     | role       u8              1: client, 2: service
     | key_len    u16 | key       the identity's tagged PublicKey
     | issued_ms  u64             unix time, ms
     | expires_ms u64             0: never
     | name_len   u8 | name
     | signer     [32]            the signing admin's AdminId
     | sig_len    u16 | sig       signature by signer over
                                  "collective cert 2" || body (everything before sig_len)
```

A certificate is valid when `signer` is on the current admin list, its
signature checks with `signer`'s `AdminPublicKey`, it hasn't expired, and
its `KeyId` isn't on the revocation list.

### Admin list

The admins are a chain of lists from the founder. List 0 is the founder
alone, and isn't written; each list after it is

```
admins = 0x01 | collective [32] | seq u64 | prev [32] | issued_ms u64
       | count u8 | (admin_len u16 | admin) * count
       | signer [32]
       | sig_len u16 | sig        signature by signer over
                                  "collective admins 1" || body (everything before sig_len)
```

Each `admin` entry is a tagged `AdminPublicKey`. List `seq` follows on
list `seq - 1` when `prev` is
`blake2b-256("collective admins 1" || list seq-1)` (zeros after list 0),
its `signer` is an admin of list `seq - 1`, its signature checks with
that admin's key, and it has 1 to 64 distinct admins. Admins of different
suites may coexist in the same list, allowing a collective founded with
Ed25519 to add Ed448 or ML-DSA admins and later retire the founder
without changing `collective`.

Any admin may make the next list: add admins, remove others. A list that
doesn't follow on the current one (a gap, another list with the same
`seq`) is refused; the relay takes one change at a time, so it orders
them, but it can't make a list.

The relay keeps the chain and sends a member the lists it lacks (its
`register` says up to which it knows); members also send them each other
(their `hello` says which `seq` they have). A membership carries the
founder's `AdminPublicKey` and the chain as it was when given; a node's
state carries the chain as far as it knows it.

Removing an admin removes what its signature is worth: its certificates
are no longer valid. So the admin who removes it signs again, in the same
operation, every certificate the removed one signed, and the revocation
list if it signed the current one (the next `seq`, the same keys). The
relay hands each holder its new certificate (`cert {cert}`, at once or
when it registers next) and the others get it in the directory; a node
keeps it in its state, in place of its membership's. The removed key can
still sign, but nothing it signs counts. An admin can't remove itself
(another admin, who signs again what it signed, does), and the last admin
can't go.

### Revocation list

```
crl = 0x02 | collective [32] | seq u64 | issued_ms u64
    | count u32 | key_id [32] * count
    | signer [32]
    | sig_len u16 | sig           signature by signer over
                                  "collective crl 2" || body (everything before sig_len)
```

Signed by an admin (of the current list, when it is taken); the list
with the highest `seq` wins. The relay keeps the latest and pushes it to
the members; members also swap it peer to peer (their `hello` says which
`seq` they have, and the one with the newer list sends it), so a revoked
identity is refused by peers that never talk to the relay again.

## Joining

An identity becomes a member in one of three ways:

- **A certificate for its key.** Its application hands its public key to
  an admin's, which signs a certificate (any role, any name) and hands it
  back with the relay's address and trust chain: nothing goes through the
  relay before the identity registers.
- **An admin's own client.** An admin signs a client certificate for its
  own identity key, and needs no one else.
- **An invite, then an approval:**

  1. An admin makes an invite for a suite and a role: a random 16-byte
     token. The relay is told
     `blake2b-256(key="collective invite 1", token)`, the role, an
     optional name and an expiry (24h by default). The invite given to
     the new identity is 81 raw bytes regardless of suite:

     ```
     cv1:<base32(suite[1] || token[16] || collective[32] || relay_id[32]), grouped>@HOST:PORT
     ```

  2. The new identity (whose suite must match `invite.suite`) connects to
     the relay (pinning `relay_id` via `XX`/`pqXX`, its handshake bound
     to `suite` and `collective`) and sends `join {token, name}`. The
     relay keeps the request (tagged `PublicKey`, role, name) and answers
     `join_pending`.
  3. An admin lists the pending requests and approves one: it signs the
     certificate (the request's tagged key, role and name) and sends it
     to the relay. The invite is used up.
  4. The relay hands `welcome {cert, founder, admins}` to the identity
     (at once, or the next time it asks with `join` again). The identity
     checks `founder.id() == collective`, validates the admin chain
     (`admins`) from `founder`, and checks the certificate against it for
     its own key.

The relay can't make members: certificates are only signed with admin
keys.

## Packets

Over UDP a packet is one datagram. Over TCP (to the relay, or direct as a
fallback) a packet is a u16 big-endian length then the packet. The first
byte is its type:

| type | name | layout |
|---|---|---|
| 1 | `init` | `suite u8`, `sender u32`, `cookie [16]`, `frag_idx u8`, `frag_cnt u8`, handshake msg1 fragment |
| 2 | `resp` | `suite u8`, `sender u32`, `receiver u32`, `step u8` (2, 3, or 4), `frag_idx u8`, `frag_cnt u8`, handshake fragment |
| 3 | `data` | `receiver u32`, `counter u64`, ciphertext (frames, then a 16-byte tag) |
| 4 | `probe` | `nonce [8]`, zero padding to 32 bytes (to the relay, UDP only) |
| 5 | `probe_reply` | `nonce [8]`, the address the probe came from |
| 6 | `relay_init` | `suite u8`, `sender u32`, `hint [8]`, `cookie [16]`, `frag_idx u8`, `frag_cnt u8`, handshake msg1 fragment |
| 7 | `cookie` | `receiver u32`, `cookie [16]` |

`sender` and `receiver` are the session indexes the two ends chose (random
u32s), as in WireGuard: a data packet is found by its `receiver` index,
not by the address it comes from, so a session survives a change of path
or of address. A packet is at most 1200 bytes (1400 between a member
and the relay, which wraps the 1200 of a forwarded packet).

### Handshake fragmentation and stateless cookies

Post-quantum handshake messages exceed the 1200-byte UDP MTU. Every
`init`, `relay_init`, and `resp` message is split into `1..=8` fragments
of at most 1120 payload bytes (`frag_idx` in `0..frag_cnt`), keeping
every datagram well below 1200 bytes. Receivers reassemble fragments in
bounded memory (per `(from, sender, step)` with a 5s expiry).

To prevent UDP amplification and unauthenticated memory exhaustion on
multi-fragment handshakes or under load, responders maintain a rotating
32-byte `CookieSecret` (rotated every 2 minutes, previous secret accepted
during grace) and compute:

```
cookie = blake2b-128(key=secret, "collective cookie 1" || remote_ip || sender u32)
```

When a UDP `init` or `relay_init` is multi-fragment (`frag_cnt > 1`) or
when the responder is above its pending-handshake load threshold, the
responder requires a valid `cookie` before allocating reassembly or
handshake state. On a missing or invalid cookie, it replies to fragment 0
with a 21-byte `cookie` packet (smaller than the incoming datagram) and
drops the rest; the initiator immediately retransmits its `init` or
`relay_init` fragments carrying the cookie.

An address on the wire: `family u8` (4, 6, or 0 for none), then the IP (4
or 16 bytes), then the port (u16).

### Handshake

The prologue is `"collective peer 1" || suite || collective` between a
client and a service, and `"collective relay 1" || suite || collective`
with the relay, so neither can be taken for the other, nor mixed across
suites or collectives.

- **Client to service (`IK` / `pqIK`):**
  - `classic25519`: `Noise_IK_25519_ChaChaPoly_BLAKE2s`
  - `classic448`: `Noise_IK_448_ChaChaPoly_BLAKE2b`
  - `pq768`: `Noise_pqIK_MLKEM768_ChaChaPoly_BLAKE2b`
  - `pq1024`: `Noise_pqIK_MLKEM1024_ChaChaPoly_BLAKE2b`

  2 handshake messages: `init` (msg1) -> `resp step=2` (msg2). The
  initiator already knows the service's full tagged `PublicKey` (from the
  directory or remembered state). A client answers no `init`.

- **Member to relay (`XX` / `pqXX`):**
  - `classic25519`: `Noise_XX_25519_ChaChaPoly_BLAKE2s`
  - `classic448`: `Noise_XX_448_ChaChaPoly_BLAKE2b`
  - `pq768`: `Noise_pqXX_MLKEM768_ChaChaPoly_BLAKE2b`
  - `pq1024`: `Noise_pqXX_MLKEM1024_ChaChaPoly_BLAKE2b`

  Because `XX` / `pqXX` transmits the responder's static key in msg2,
  `RelayAddr` and `Invite` only need the relay's compact 32-byte `KeyId`.
  The initiator verifies `responder_static_key.id() == expected_relay_id`
  immediately upon receiving msg2, before transmitting its own static key
  in msg3. Classical `XX` finishes in 3 messages (`relay_init` ->
  `resp step=2` -> `resp step=3`); `pqXX` finishes in 4 messages
  (`+ resp step=4` carrying the responder's final KEM ciphertext).

Common rules:

- Responders answer well-formed inits (the certificate comes on the
  control stream) and drop sessions that haven't authenticated within 5s.
- Peer inits are sent on every candidate path at once (the relay, each
  endpoint). The responder answers the first copy, on the path it came
  from, and ignores duplicates (keyed by BLAKE2b-256 of msg1).
- Forged `resp` packets do not destroy an in-flight initiator handshake:
  the initiator ignores invalid `resp` packets and continues waiting for
  the genuine responder.
- The initiator retries after 1s, 2s, 4s (new handshakes), and gives up
  after 10s.
- **Key confirmation.** A responder session only replaces an established
  one when a valid data packet arrives on it: a replayed init gets a
  response no one can use, and changes nothing.
- **Simultaneous opens.** A member that gets an init from a peer while
  its own init to that peer is pending answers it only if its `KeyId` is
  greater (byte-wise) than the peer's; otherwise it ignores it and waits
  for the answer to its own.

Transport: hiss datagram mode, the `counter` explicit in each data packet
(the AEAD's nonce, the header its associated data), the keys ratcheting
every 2^20 packets per direction (Noise `Rekey`). The counter is also the
packet number of the reliability layer. A counter already seen, or more
than 4096 behind the highest, is dropped (replay).

### Frames

The plaintext of a data packet is a sequence of frames. Numbers are QUIC
varints (1, 2, 4 or 8 bytes, the top two bits giving the length).

| type | name | content |
|---|---|---|
| 0 | padding | the rest of the packet is zeros |
| 1 | ping | nothing: asks for an ack |
| 2 | ack | `largest`, `delay_us`, `ranges`, `first`, then `ranges` × (`gap`, `len`) as in QUIC |
| 3 | stream | `id`, `offset`, `len`, data |
| 4 | stream_fin | the same, and the stream ends after it |
| 5 | max_stream_data | `id`, `max`: the peer may send up to `max` bytes on `id` |
| 6 | reset_stream | `id`, `code`, `final_size`: the sender abandons the stream at `final_size` bytes |
| 7 | stop_sending | `id`, `code`: the receiver doesn't want more |
| 8 | datagram | `len`, data: unreliable, not retransmitted |
| 9 | path_challenge | `data [8]` |
| 10 | path_response | `data [8]`, the address the challenge came from (family 0 when not UDP) |
| 11 | close | `code`, `len`, reason |
| 12 | max_data | `max`: the peer may send up to `max` total bytes across application streams |
| 13 | pn_base | `base`: packet-number base for the current key epoch (sent until first ack in epoch) |

Every frame but `ack`, `padding`, `close`, `path_challenge`, `path_response` and `pn_base` asks for an ack.

### Reliability, flow and congestion control

QUIC's (RFC 9002) in small:

- ACKs carry ranges; one is sent after two packets that ask for one, or
  25 ms after the first.
- A packet is lost when 3 later ones are acked, or when it is 9/8 of the
  RTT older than one acked. A probe timeout (srtt + 4·rttvar + 25 ms,
  doubling) sends a ping, or the oldest data again.
- Lost stream data is sent again in new packets (a counter is never
  reused).
- NewReno: 10 packets to start, halved on loss once per round, 2 at
  least. Datagrams count against the window and are dropped, not queued,
  when it is full.
- **Pacing**: a token-bucket pacer (RFC 9002 §7.7) allows bursts up to
  4 packets, then spaces further congestion-controlled packets at
  `1.25 · cwnd / srtt`. Pure ACKs, probes, path checks and closes bypass
  pacing.
- **Per-stream flow control**: each stream may receive 1 MiB beyond what
  its reader consumed; more is granted with `max_stream_data` as the
  reader consumes.
- **Connection-level flow control**: all application streams combined may
  receive at most 4 MiB beyond what has been consumed (or discarded via
  `reset_stream` / `stop_sending`); more is granted with `max_data`.
  Stream 0 (the control stream) is exempt so application backpressure can
  never stall control traffic or re-handshakes.
- When the session moves to another path, the RTT, the congestion window
  and the pacer reset.

### Ephemeral re-handshakes

To provide post-compromise security and periodic fresh ephemeral keys
without interrupting open streams, the initiator of an established session
(the client for peer sessions, the member for relay sessions) starts an
in-session `IK`/`pqIK` re-handshake every 1 hour (or every 2^24 packets sent
in one epoch) over the control stream:

- Prologue: `"collective rekey 1" || kind (1=peer, 2=relay) || suite || collective || prev_rekey_hash || epoch (u64 BE)`.
- Initiator sends `rekey_init {epoch, index, msg}` (msg1) with a fresh
  local session index `index`.
- Responder verifies the peer's static key and `epoch == current + 1`,
  allocates a fresh local session index, stages the new receive/send keys
  without switching sending yet, and answers `rekey_resp {epoch, index, msg}`
  (msg2) under the current keys.
- Initiator finishes `IK`/`pqIK`, activates the new keys immediately (keeping
  the previous receive keys for a 30s grace window so in-flight packets still
  decrypt), and sends a confirming packet under the new keys.
- On the first valid packet decrypted under the staged keys, the responder
  promotes them to active and moves its previous receive keys to the 30s
  grace window.
- Because each new Noise transport starts its AEAD `counter` at 0, packets
  in the new epoch carry `pn_base {base}` until the peer acknowledges a
  packet from the new epoch, keeping reliability packet numbers (`base + counter`)
  continuous across key transitions. Previous-epoch keys are dropped and
  zeroized when the 30s grace window expires.

### Streams

- Stream 0 is the **control stream**, open from the start. Outgoing
  control messages are queued atomically so flow-control backpressure can
  never split or interleave a framed message.
- The initiator of the session opens odd ids, the responder even ids
  (from 2), by sending on them. Ids are not reused.
- A stream is bidirectional; each direction ends with a `stream_fin` or a
  `reset_stream`.
- The first bytes of an application stream name the service it is for:
  `len u8` (must be non-zero), then the name (UTF-8). The accepting side
  reads it before handing the stream to the application.

On the control stream a message is a u32 big-endian length then one
MessagePack map (1 MiB at most), nothing after it. Its `t` field (a
string) names the message; its other keys are the fields below. Unknown
fields and unknown messages are ignored; a field that is optional may be
missing or nil.

Only this part of MessagePack is used, and a message that uses any other
is malformed (and skipped):

| type | forms |
|---|---|
| nil, false, true | `c0`, `c2`, `c3` |
| unsigned integer | positive fixint, `cc`–`cf` (uint 8 to 64) |
| string (UTF-8) | fixstr, `d9`–`db` |
| binary | `c4`–`c6` |
| array | fixarray, `dc`, `dd` |
| map | fixmap, `de`, `df`; keys are strings, each once, 64 entries at most |

No negative integers, floats or extensions; values nest 8 deep at most.
Fields hold unsigned integers (`id`, `crl`, `admins`, `since`, `cursor`,
`next_cursor`, `*_ms`), strings (names, addresses, `kind`, `role`:
`"client"` or `"service"`, `message`), booleans (`online`, `more`),
binary (`cert`, `crl` lists, admin lists, `founder`, `key`, `signer`,
`sig`, `op`, `token_hash` [32], `token` [16]), arrays and maps of those.

Below, messages are shown as JSON for reading; `<bin>` is a binary
value.

## Between a client and a service

The client sends the first message on the control stream:

```json
{"t":"hello","cert":<bin>,"crl":7,"admins":2,"endpoints":[{"addr":"192.168.1.20:7701","kind":"local"}]}
```

The service defers sending its own `hello` (and endpoints) until the
client's certificate has been verified: for the key of the handshake, of
role `client`, signed by a current admin, not expired, not revoked. No
application stream is accepted before verification.

If the client's certificate was signed by an admin the service does not
know yet, and the client's `hello` advertises a higher `admins` sequence
than the service has, the service sends:

```json
{"t":"need_admins","since":1}
```

and the client responds with `admins {lists}` so the service can advance
its admin chain and finish verifying the client's certificate. Once
verified, the service sends its `hello` (and any newer `admins`/`crl`).

After `hello`, either side may send:

- `{"t":"endpoints","endpoints":[...]}`: where the sender can be reached
  now (sent again when that changes).
- `{"t":"punch","endpoints":[...],"hard_nat":false,"birthday":false}`:
  Tailscale's *call me maybe*. Sent when a session is still on the relay
  or after a network change so both peers probe each other simultaneously.
  When one peer is behind an endpoint-dependent (hard/symmetric) NAT and
  the other behind an easy NAT (or after normal punching fails), `birthday`
  is set: the hard-NAT side opens up to 256 ephemeral UDP sockets targeting
  the peer's reflexive address while the easy-NAT side sprays 256 random
  ports on the hard-NAT peer's public IP, binding the winning ephemeral
  socket once a `path_response` succeeds.
- `{"t":"crl","crl":<bin>}`: from the side whose `hello` showed the
  newer list.
- `{"t":"admins","lists":[<bin>,...]}`: the admin lists after the other
  side's `admins`, in order, from the side that has them.
- `{"t":"need_admins","since":1}`: asks a peer with a newer admin chain
  for lists after `since`.
- `{"t":"rekey_init","epoch":1,"index":...,"msg":<bin>}` /
  `{"t":"rekey_resp","epoch":1,"index":...,"msg":<bin>}`: in-session
  ephemeral `IK`/`pqIK` re-handshake messages.

Streams are opened by the client only; one a service opens is stopped.
Both sides periodically re-check peer certificates against expiry,
revocations, and admin changes, closing sessions whose certificates are
no longer valid.

Endpoint kinds: `local` (an interface address and the member's port),
`reflexive` (as the relay saw it), `mapped` (a port mapped on the router),
`advertised` (given in the configuration: a forwarded port, a DNS name;
port 0 means the member's own port). A name is looked up by its member,
which sends the address: an endpoint that isn't an address is ignored.

### Paths

A session is not tied to a path. The paths to a peer:

1. **direct UDP** to one of its endpoints;
2. **direct TCP** to a `local` or `advertised` endpoint (the member
   listens on TCP at its UDP port), when UDP doesn't get through;
3. **the relay**, always there while the relay session is up.

Finding and keeping a direct path:

- On a new session, on new endpoints (from `hello`, `endpoints`, the
  directory), and every 20s while the session is in use: a
  `path_challenge` to every endpoint. The answer comes back from where it
  was sent: that path works, and its RTT is measured. A challenge that
  arrives from an address we didn't know (a NAT's mapping) makes it a new
  candidate (as ICE's peer-reflexive ones).
- A challenge that arrives on a direct path not trusted yet gets a
  challenge back on that path, besides the response: it got through, so
  the way back is likely open too (our own pings opened our NAT), and
  checking it at once saves waiting for the next round. With both sides
  pinging each other's reflexive endpoints, this is the hole punch: the
  first pings are dropped by the NAT in front of the other side, and the
  ones after that get through.
- A direct path is trusted for 6.5s after its last answer. While the
  session is in use, the path in use gets a challenge every 3s.
- The session uses the trusted direct UDP path with the lowest RTT; else a
  direct TCP one; else the relay. It moves to another direct path only
  for an RTT better by 10%, and by 1 ms at least (so two paths of about
  the same RTT, on the LAN, don't flap).
- After 2s of challenges without a UDP answer, TCP connections are tried
  to the `local` and `advertised` endpoints.

A session is **in use** while it has open streams or carried application
data in the last 45s. A ping goes out after 10s without sending anything
(it keeps NAT mappings open). A session that received nothing for 30s is
dead: its streams fail. A session between a client and a service with no
open stream and no application data for 120s is closed (the relay session
never is).

A member configured not to go direct doesn't probe at all: no challenges,
no answers to them, no reflexive address, no endpoints (its endpoints are
omitted from `register`, `hello`, and `endpoints`). All its sessions go
through the relay.

**Closing.** `close` is sent once the data already queued is out (acked),
or after 1s, whichever comes first, so that a last message (a revocation
list, the end of a stream) isn't lost to the close.

### Finding out where we are

- **Local**: the addresses of physical/non-virtual interfaces (filtering
  out loopback, link-local, Docker/bridge, VPN/tunnel, and peer-to-peer
  interfaces) with the member's port, watched via OS link/route change
  events (`PF_ROUTE` / `AF_NETLINK`).
- **Reflexive & NAT classification**: a `probe` to each relay's UDP port
  (on each of its addresses, v4 and v6) from the member's UDP socket, at
  start, on link changes, and every 20s; the `probe_reply` measures RTT
  (selecting the lowest-RTT `home_relay`) and compares observed external
  ports across distinct destination IPs (and peer `path_response`
  observations) to detect endpoint-dependent (hard/symmetric) NATs. A
  self-probe to our own reflexive IPv4 tests router hairpinning.
- **Mapped**: PCP (IPv4 and IPv6 firewall pinholes), NAT-PMP, and UPnP
  IGD on the default gateway (probed concurrently, refreshed immediately
  on link/gateway changes, rejecting RFC 1918 and CGNAT double-NAT IPs).
- **NAT64 & PMTUD**: detects RFC 7050 `ipv4only.arpa` NAT64 prefixes for
  IPv6-only networks; caps relayed UDP packets to 1160 bytes (fitting
  IPv6's 1280-byte minimum MTU after relay framing) and runs DPLPMTUD
  padded probes up to 1360 bytes on direct UDP paths with `IP_DONTFRAG`
  and PTO blackhole recovery.

## Relays

Each relay listens on one port, UDP and TCP (7700 by default), serving all
four suites simultaneously. On TCP, relays auto-detect raw u16-BE framing
or an `HTTP/1.1 Upgrade: collective` handshake on the same port (allowing
HTTP `CONNECT` proxies and external TLS termination on port 443 via
nginx/Caddy). A membership may list several relays (`relay` plus `relays`):
members connect with UDP-first + Happy Eyeballs TCP fallback across all
resolved addresses, select their lowest-RTT registered relay as their
`home_relay`, advertise `home_relay` in the directory, forward peer packets
via the recipient's `home_relay`, and fail over automatically if a relay
goes down.

**Several collectives.** A relay serves the collectives its operator
added (by their 32-byte ids), and may add and remove them while it runs.
A session with the relay is with one collective and one suite, the ones
its handshake prologue bound. Since the relay must know the prologue to
read the init, the init to the relay is a `relay_init`, which names the
collective by a hint:

```
hint = blake2b-256("collective relay hint 1" || relay_id || collective)[..8]
```

(so whoever watches doesn't learn the collective's id, nor link its
sessions across relays). The relay doesn't answer an init for a
collective it doesn't serve, nor a plain `init`. Everything below is per
collective: the directory, the pushes, invites and requests, the admin
chain and the revocation list, the admins' operations (signed by one of
that collective's admins), and forwarding, which only goes to members of
the session's own collective. Probes are answered for anyone.

### Control messages

Requests carry an `id`, which their reply has too; pushes have none.

Member to relay:

| message | reply |
|---|---|
| `register {cert, admins, founder?, endpoints}` | `registered {observed, crl}`: then pushes |
| `endpoints {endpoints}` | none |
| `directory {cert?, founder?, cursor}` | `directory {members, more, next_cursor}`: paginated service entries `{cert, online, endpoints}` |
| `join {token, name}` | `join_pending {}`, or `welcome {cert, founder, admins}` once approved |
| `admin {op, signer, founder?, sig}` | `admin_ok {...}` |
| `rekey_init {epoch, index, msg}` | `rekey_resp {epoch, index, msg}` |

and any request may get `error {message}` instead.

Responses that can grow large with post-quantum certificates
(`directory` and `admin_ok` for `state`) are **paginated** with a 512 KiB
per-page budget (`PAGE_BUDGET`), staying safely beneath the 1 MiB control
message limit. When `more` is true, the caller repeats the request with
`cursor: next_cursor`.

On `register`, before `registered`, the relay sends `admins {lists}` (the
lists after the member's `admins`) and, if it holds a certificate for the
key signed again since the one shown, `cert {cert}`; it registers the
member with that one. A certificate shown whose signer is no admin now is
refused, unless the relay holds one signed again.

Relay to member (pushes): `member {member}` when a service registers,
changes endpoints or goes away (`online: false`); `crl {crl}` when there is
a new list; `admins {lists}` when there is a new admin list; `cert {cert}`
when its certificate was signed again; `replaced {}` when the same key
registered from elsewhere (the newest registration wins; the replaced one
stops). A member whose certificate is no longer valid (expired, revoked,
or its signer went and it wasn't signed again) loses its session.

`admin`: `op` is binary holding the MessagePack of the operation (a map
whose `op` field names it), `signer` is the admin's 32-byte `AdminId`,
`founder` is optionally the founder's `AdminPublicKey` (so a freshly
started relay learns the founder key for `collective`), and `sig` is the
signature by `signer` of `"collective admin 1" || handshake_hash || op`
(bound to this session's handshake hash so it can't be replayed
elsewhere). The relay checks that `signer` is a current admin and the
signature over those exact bytes before it reads them; an operation it
doesn't know gets an `error`:

| op | does |
|---|---|
| `{"op":"invite","token_hash","role","name","expires_ms"}` | adds an invite, for a client or a service |
| `{"op":"invites"}` | lists them |
| `{"op":"pending"}` | lists the join requests (each with its tagged `PublicKey`, role, name) |
| `{"op":"approve","cert"}` | makes a member (the request's role and name), uses the invite up |
| `{"op":"deny","key"}` | drops a request (by 32-byte `KeyId`) |
| `{"op":"revoke","crl"}` | a new revocation list (it is itself signed) |
| `{"op":"remove","key"}` | forgets a member (by 32-byte `KeyId`; revoke it too) |
| `{"op":"state","cursor"}` | `admin_ok {certs, crl, admins, founder, more, next_cursor}`: paginated certificates, revocation list, admin chain, founder key |
| `{"op":"admins","list","certs","crl"?}` | the next admin list, with the certificates (and the revocation list) signed again in place of those of the admins it drops |

Only members may use `directory`: one that doesn't register shows its
certificate in the request (`cert`), which the relay checks and
remembers. Only registered members may send `endpoints` and forward.

### Forwarding

A `datagram` frame from a member to the relay is `0x01 || to [32] ||
packet`; the relay sends it to that member's session as `0x02 || from [32]
|| packet`, if one is a client and the other a service (`to` and `from`
are 32-byte `KeyId`s). The packet is one between them (an `init`
fragment, a `resp` fragment, a `cookie`, or a `data` packet), so the
relay forwards what it can't read. Datagrams that don't fit the window
are dropped: the reliability between the two makes up for it.

## Future work

- Native TLS client/server termination in `collective-relay` (currently
  delegated to an external reverse proxy via `HTTP/1.1 Upgrade: collective`).
