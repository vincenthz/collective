# collective

A *collective* is a set of services, and the clients that may reach them.
Clients open encrypted streams to services by key or by name: directly
when they can (on the LAN, through NATs), through a relay when they can't.
It follows Tailscale's ideas (a coordination point that knows everyone's
key and where they are, NAT traversal by pinging each other's endpoints at
once, the relay as the last resort and a way in, a silent move from the
relay to a direct path) without being a VPN: an application embeds the
library, as a client or as a service, and gets streams.

The protocol (`collective`) is sans-IO: it opens no socket, touches no
file, starts no thread, reads no clock and asks the OS for no random
bytes. The application carries its packets, gives it the time and random
bytes, and stores what it has to keep, in its own event loop.
`collective-node` is a runtime for it, for applications that are happy
with blocking calls and threads: sockets on a poll loop, streams as
`Read`/`Write`, port mapping, the admins' operations over TCP.

- **Crypto agility**: four suites (`classic25519`: X25519+Ed25519,
  `classic448`: X448+Ed448, `pq768`: ML-KEM-768+ML-DSA-65, `pq1024`:
  ML-KEM-1024+ML-DSA-87). Fixed 32-byte identifiers (BLAKE2b-256 hashes)
  keep addresses, invites, and directory handles compact even for
  post-quantum keys.
- **Roles**: each identity is a client or a service, as its certificate
  says. Clients open sessions to services; services take them, and open
  none. The relay's directory lists the services.
- **Membership**: admins sign the certificates. The collective's id is
  its founder's 32-byte admin id; the admin list is a chain from it, each
  list signed by an admin of the one before, and any admin may change it
  (including migrating across signature suites, e.g. from Ed25519 to
  Ed448 or ML-DSA-87). Removing an admin signs again what it signed, so
  its clients and services stay in and its key can't let anyone else in.
  Revocation is a signed list that spreads through the relay and between
  members.
- **Joining**: a certificate for the identity's key, signed by an admin
  and handed over by the application; an invite and an admin's approval;
  or, for an admin, a client certificate it signs itself.
- **Sessions**: Noise `IK`/`pqIK` between a client and a service and
  `XX`/`pqXX` with the relay (ChaCha20-Poly1305, BLAKE2s/BLAKE2b), with
  handshake fragmentation, stateless anti-amplification cookies over UDP,
  and seamless timer-driven ephemeral re-handshakes (`IK`/`pqIK` every
  1 hour); multiplexed streams over UDP with QUIC-like reliability (acks,
  loss recovery, NewReno, packet pacing, per-stream and connection-level
  flow control), TCP when UDP doesn't get through.
- **Discovery**: the relay's directory (services' keys, names, endpoints:
  their local addresses, the address the relay sees, a port mapped on the
  router by PCP, NAT-PMP or UPnP); the endpoints remembered from before.
- **The relay** listens on one port, UDP and TCP, forwards what it can't
  read (between a client and a service only), keeps the directory, the
  admin chain and the revocation list, and takes join requests and the
  admins' signed operations. One relay can serve several collectives, kept
  apart.
- **No IO of its own**: the application holds its identity, its
  membership and its node's state, and keeps them as it likes. One
  application may be in several collectives, an identity in each.

To set one up step by step, see [GETTING_STARTED.md](GETTING_STARTED.md).
The wire format is in [PROTOCOL.md](PROTOCOL.md).

## The relay

`cargo build --release` gives `collective-relay`. It needs a machine every
member can reach (a public address, port 7700 UDP and TCP):

```sh
relay$ collective-relay keygen
classic25519  6nmsn-favee-ywbhm-...-aq
classic448    ...
pq768         ...
pq1024        ...
relay$ collective-relay add pggcm-ji7yl-cleyb-...-da    # a collective's id
relay$ collective-relay run
```

`collective-relay add`, `remove` and `list` manage the collectives served,
and a running relay picks up the changes. Keys, collective ids and invites
are written in base32 in groups of 5 (`abcde-fghij-...`); they can be
typed back without the dashes, in any case.

## The library

### Sans-IO

[`core::Core`](crates/collective/src/core.rs) is a client or a service.
The application feeds it what arrives (`handle_udp`, `handle_tcp`,
`tcp_connected`, `tcp_closed`, `set_local_addrs`, `set_mapped`), sends
what it gives (`poll_transmit`: a UDP datagram, a TCP packet, a TCP
connection to open), calls `tick` at `timeout`, reads `poll_event`
(sessions ready, closed, streams opened, the relay up or down), and reads
and writes streams on the sessions (`session_mut`). What it learns comes
out of `take_dirty` to be kept, and goes back in with `load_saved`.
`Core::new` takes the time twice, the same moment as an `Instant` and as
unix ms, and a 32-byte random seed.

Nothing asks the system for time or randomness: what is signed or checked
takes `now_ms`, and what is random takes its bytes (`Identity::generate`
and `AdminKey::generate` 32, `Admin::invite` a 16-byte token,
`RelayCall::new` a seed).

[`call::RelayCall`](crates/collective/src/call.rs) is a short session with
the relay, carried the same way (over TCP), and
[`admin`](crates/collective/src/admin.rs) makes the operations sent over
it and reads the replies: `Admin::invite`, `approve`, `revoke`,
`add_admin`, `remove_admin` (with the `State` the relay sends), `join`
and `joined`, `directory` and `services`. Certificates for a key, and an
admin's own client, need no relay at all (`Admin::certify`,
`Admin::own_client`).

### With collective-node

The same, blocking. A collective, and its founder's client:

```rust
use collective_node::admin::Admin;
use collective_node::os::random;
use collective::{AdminKey, Identity, RelayAddr, Suite};

let relay: RelayAddr = "6nmsn-favee-ywbhm-...-aq@relay.example.org:7700".parse()?;
let suite = Suite::Classic25519;          // or Classic448, Pq768, Pq1024
let key = AdminKey::generate(suite, random());  // keep it: it is the founder's
let id = key.collective();                      // the relay operator `add`s it
let admin = Admin::new(key, id, relay.clone(), Identity::generate(suite, random()));
let membership = admin.own_client("laptop")?;   // a client signed by itself
```

A service, let in by its key (its application sends the key to an admin's
and gets the certificate back), or by an invite:

```rust
use collective::{Membership, cert::Role};

// on the admin's side
let cert = admin.certify(Role::Service, service_key, "files", 0)?;
let trust = admin.state()?.trust;
let membership = Membership::new(&cert, relay.clone(), &trust);   // to the service

// or: an invite, the service asks with it, an admin approves
let invite = admin.invite(Role::Service, Some("files"), collective_node::admin::INVITE_TTL)?;
// service side: collective_node::admin::join(&me, &invite, "files", &|_| {}, timeout)?
// admin side:   admin.approve("files")?
```

Then each side starts its node, and the service accepts what clients open:

```rust
use std::io::{Read, Write};
use collective_node::{Config, Node};

let mut config = Config::new(me, membership);
config.state = Some(dir.join("state.json"));    // what the node remembers
let node = Node::start(config)?;

// a client
let mut s = node.connect("files", "get")?;      // the service (a name or a key), the stream's name
s.write_all(b"hello\n")?;
s.finish();
let mut back = String::new();
s.read_to_string(&mut back)?;

// a service
let inc = node.accept()?;   // inc.peer (the client's key, name), inc.service, inc.stream
```

`Stream` is `Read` and `Write` (and so is `&Stream`, to read and write from
two threads); `finish` ends our side, `reset` abandons it, `close` waits for
what was written to be acked. `node.status()` gives the peers, their paths
and RTTs. [`examples/echo.rs`](crates/collective-node/examples/echo.rs) is a
whole program.

The admins: `admin.add_admin(other)`, `admin.remove_admin(other)` (the
certificates `other` signed are signed again by `admin`), `revoke`,
`invites`, `pending`, `deny`, `state`. Every member that registers can
see the services (`collective_node::admin::services`); which client may do what with a
service is the service's business: `Incoming::peer` says who it is.

## How it is built

- `crates/collective`: the protocol, sans-IO. Time is a parameter (an
  `Instant` for timers, unix ms for signing and checking certificates);
  random bytes are given as arrays, or a 32-byte seed for what keeps
  running (`random::Random`, BLAKE2b with fast key erasure).
  - `session`: one encrypted session: packets and frames, reliability,
    streams, the paths to the peer and the choice between them.
  - `core`: a client or a service: its sessions with the relay and its
    peers, handshakes, certificates, the admin chain and revocation, the
    directory, endpoints.
  - `call`, `admin`: a short session with the relay; joining and the
    admins' operations over it.
  - `cert`: certificates, admin lists, revocation lists, and `Trust`, which
    checks certificates against what is known of them; `noise`, `wire`,
    `control`, `keys`: the protocol's other pieces.
- `crates/collective-node`: a runtime (`os`: the OS's random bytes and
  the wall clock, for the protocol).
  - `node`: sockets on a mio poll loop running the core, streams handed to
    the application's threads, the state file.
  - `portmap`, `netif`: port mapping on the router, the interfaces'
    addresses.
  - `rpc`, `admin`: relay calls over TCP, the admins' operations and
    joining, blocking.
  - `files`, `fsec`: keys and memberships in private files.
- `crates/collective-relay`: the relay (library and binary).

macOS, Linux and Windows. The private files `collective-node` writes (a
node's state, keys and memberships with `files`, the relay's) must be the
user's and nobody else's: mode 0600 in a 0700 directory on Unix; on
Windows, an ACL that only grants the user and SYSTEM (a file that lets
anyone else but the Administrators read or change it is refused).

On Windows, the firewall asks the first time the application listens
whether to allow it. Allowed, others on the LAN can reach it directly.
Refused, it still reaches them and they answer, and hole punching still
works, but a client on the LAN can't start a direct path to it.

## Tests

`cargo test`:

- sessions over a lossy, reordering network; replays; moving
  from the relay to a direct path; the wire formats; certificates, the
  admin chain (its order, forks, removed admins), revocation;
- a client and a service reaching each other on the LAN without a relay,
  from the endpoints remembered; a service that learns a newer admin list
  from a client's hello; what may not talk to what; a revoked service
  refused;
- **hole punching**: a client and a service behind port-restricted NATs
  and a relay on a public address, all simulated. The session starts
  through the relay, the endpoints the relay saw cross over, both sides
  ping each other at once, the NATs open, and both move to the direct
  path (about 3s);
- end to end, on this machine: a real relay, a founder, services and
  clients; joining by invite, by a certificate alone, an admin's own
  client; a 3 MiB echo moving to a direct path, a client that only goes
  through the relay, many streams at once, connecting by key; clients
  that can't be reached, a service that can't connect; revocation cutting
  a session; a second admin who removes the founder, the founder's
  certificates signed again and still good. Then a second collective,
  added to the running relay, with members on the same machine and the
  same names as the first: they reach each other, not the first
  collective's members, and lose the relay when it stops serving their
  collective.

One test is ignored because it needs the real network: the router's port
mapping.

## Not done

- Several relays: one for now, though the directory leaves room for a home
  relay per member.
- Hard NATs (symmetric on both sides): that goes through the relay. There
  is no birthday probing.
