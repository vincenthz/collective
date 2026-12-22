# Getting started

This guide sets up a collective with a relay, a service and a client, then
opens a stream from the client to the service. The application here is
[`examples/echo.rs`](crates/collective-node/examples/echo.rs): a service that
echoes, a client that sends it a line, and the few things an admin does.
A real application does the same through the library (`collective`,
sans-IO, in its own event loop, or `collective-node`, the runtime the
example uses), and keeps its keys and membership as it likes. For what collective is and how it works, see
the [README](README.md) and [PROTOCOL.md](PROTOCOL.md).

You need:

- Rust 1.88 or newer, on macOS, Linux or Windows;
- a machine for the relay that every member can reach: a public address
  (or one on a network all members share), with port 7700 open for UDP
  and TCP;
- the machines the service and the clients run on. They need no open
  port: they reach each other through NATs, and fall back to the relay
  when they can't.

## 1. Build

From a checkout of this repository:

```sh
cargo install --path crates/collective-relay    # `collective-relay`, on the relay's machine
cargo build --release -p collective-node --example echo   # target/release/examples/echo, everywhere else
```

The example keeps its files in `COLLECTIVE_DIR`: set it on each machine
(`export COLLECTIVE_DIR=~/.echo`, a directory only you can read).

## 2. Give the relay a key

On the relay's machine:

```sh
relay$ collective-relay keygen
classic25519  dgf2c-giw4t-4zyau-jw72h-kfvqi-7pjkt-rwvbc-l5vml-dacmi-mf4ly-pq
classic448    ...
pq768         ...
pq1024        ...
```

One relay seed derives keys for all four suites (`classic25519`,
`classic448`, `pq768`, `pq1024`) and serves them all on the same port.
Members use the 32-byte key ID for their suite together with the relay's
address, written `KEY@HOST:PORT`. `collective-relay pubkey` prints the
default (`classic25519`) ID, `--suite SUITE` prints one suite, and
`--all` prints all four.

Keys and ids are long, but they can be typed back without the dashes, in
any case.

## 3. Found the collective

The founder is the collective's first admin: its key lets clients and
services in, puts them out, and names other admins. Here the founder's
machine is also a client, `laptop`:

```sh
laptop$ echo found dgf2c-giw4t-...-pq@relay.example.org:7700 laptop
collective 2h6ck-hrbm4-...-rq: the relay serves it with `collective-relay add 2h6ck-hrbm4-...-rq`
```

The printed id is the collective's id (the founder's 32-byte admin id).
Set `COLLECTIVE_SUITE` (`classic25519`, `classic448`, `pq768`, or
`pq1024`) to choose a suite when founding; invited members automatically
use the suite encoded in their invite. Keep `admin.key` safe: whoever
holds it is an admin. An application calls `AdminKey::generate`, and
`Admin::own_client` or `Cert::sign` for its own client.

## 4. Start the relay

On the relay's machine, serve the collective and start the relay:

```sh
relay$ collective-relay add 2h6ck-hrbm4-...-rq
relay$ collective-relay run
listening on 0.0.0.0:7700 (udp, tcp)
listening on [::]:7700 (udp, tcp)
relay key dgf2c-giw4t-...-pq
serving collective 2h6ck-hrbm4-...-rq
```

Leave it running (under systemd, launchd, a service manager, or `tmux` to
try it out). A running relay picks up `add` and `remove`; `list` shows
what it serves.

## 5. Let a service in

The admin makes an invite for a service named `files`; the service's
machine asks with it, and waits:

```sh
laptop$ echo invite service files
cv1:qpjno-2dvja-...@relay.example.org:7700
server$ echo join 'cv1:qpjno-2dvja-...' files
waiting for an admin to approve files (mcnaw-mcexa-...-kq)
```

The admin checks the request (the key printed on both sides must be the
same) and approves it:

```sh
laptop$ echo pending
files service mcnaw-mcexa-...-kq
laptop$ echo approve files
files is a service now
```

and the service's `join` ends: `files is a service of 2h6ck-...`. Then it
serves:

```sh
server$ echo serve
files serving echo
```

An application can skip the invite: it sends its service's public key to
an admin's application, which signs a certificate for it
(`Admin::certify`) and sends back the membership.

## 6. Let a client in, and connect

The same, with an invite for a client:

```sh
laptop$ echo invite client phone
phone$ echo join 'cv1:...' phone
laptop$ echo approve phone
```

The client finds the services in the relay's directory, and opens a
stream to one by name:

```sh
phone$ echo services
files mcnaw-mcexa-...-kq online
phone$ echo send files
files said: hello
```

The first stream goes through the relay; the session moves to a direct
path (the LAN, a hole punched through the NATs) as soon as one works,
without the application noticing. `laptop`, the founder's client, can
send too.

Clients reach services, and nothing else: a client isn't one to reach,
and a service opens no streams (`echo send` on `server` is refused).

## 7. Manage the collective

On the admin's machine: `echo revoke NAME` puts a client or a service out
(its sessions end, and the relay and the others refuse it). The library
does the rest: `Admin::invites`, `deny`, `add_admin` (another admin, who
can do all of this too), `remove_admin` (the certificates the removed
admin signed are signed again, so its clients and services stay in).

## Trying it on one machine

Everything can run on one machine: a relay listening on
`127.0.0.1:7700` (`collective-relay run --listen 127.0.0.1:7700`, and
`found KEY@127.0.0.1:7700 ...`), and one `COLLECTIVE_DIR` per member. Each
node picks its own port.

## Several apps, several collectives

Each app is its own collective, with its own admin, and one relay can
serve them all (`collective-relay add` each id). An application in several
collectives holds an identity, a membership and a state file for each, and
starts a node for each; one in a single collective as a service and a
client holds two identities. Members of one collective can't see or reach
those of another, even with the same names.

## Where the files are

The library chooses no files: an application gives it its keys and its
membership, and keeps what the node learns between runs (peers, admin
lists, revocations): `Core::take_dirty` and `load_saved`, or a state file
with `collective-node` (`Config::state`). The relay keeps
its files in `~/.config/collective-relay` (`%APPDATA%\collective-relay` on
Windows), or `--dir DIR`. Key and state files must be readable only by
you: collective creates them that way and refuses them otherwise.

## When it doesn't work

- **"no answer to the handshake: is its key ..., and does it serve this
  collective?"**: the relay isn't reachable at that address, its key isn't
  the one given, or it doesn't serve this collective yet
  (`collective-relay add ID`, then `collective-relay list` to check).
- **A service shows `offline`**: its node isn't running. Services are only
  online while their application runs.
- **"not signed by an admin"**: the certificate's signer was removed from
  the admin list and it wasn't signed again; the node gets the new one
  from the relay when it registers, or an admin certifies it again.
- **The path stays on the relay**: both machines are behind NATs that
  change ports for every destination (symmetric NATs), or a firewall drops
  UDP. Traffic still flows through the relay. A forwarded port, given in
  `Config::advertise`, gives a direct path.
- **Windows**: the firewall asks the first time the application listens.
  Allowing it lets machines on the LAN reach it directly.
- **`Config::log`** shows what a node does: paths tried, handshakes, the
  relay.
