//! A relay, an admin's client, services and clients on this machine:
//! joining with an invite and an admin's approval, or with a certificate
//! alone; streams from clients to services, directly and through the
//! relay, moving from the relay to a direct path; what may not talk to
//! what; revocation; a second admin who removes the founder, whose
//! certificates are signed again. Then a second collective (another
//! app's) on the same relay, its members on the same machine: apart from
//! the first. No files but the nodes' state: keys and memberships are in
//! memory, as an application that keeps them its own way would have them.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use collective::cert::Role;
use collective::keys::{AdminKey, CollectiveId, Identity};
use collective::wire::PathAddr;
use collective::{Membership, RelayAddr};
use collective_node::admin::{self, Admin};
use collective_node::os::{now_ms, random};
use collective_node::node::{Config, Node};
use collective_relay::Relay;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("collective-e2e-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn log(name: &'static str) -> collective_node::Log {
    Arc::new(move |m: &str| eprintln!("[{name}] {m}"))
}

/// A member: its key and membership
type Member = (Identity, Membership);

fn config(member: &Member, name: &'static str, direct: bool) -> Config {
    let mut c = Config::new(member.0.clone(), member.1.clone());
    c.state = Some(tmp(name).join("state.json"));
    c.port = 0;
    c.portmap = false;
    c.direct = direct;
    // this machine's loopback, our port: direct paths that work anywhere
    c.advertise = if direct {
        vec!["127.0.0.1:0".into()]
    } else {
        Vec::new()
    };
    c.log = Some(log(name));
    c
}

fn start(member: &Member, name: &'static str, direct: bool) -> Node {
    Node::start(config(member, name, direct)).unwrap()
}

/// A new collective served by `relay`: its founder's admin key
fn founder(relay: &RelayAddr) -> Admin {
    let key = AdminKey::generate(random());
    let c = key.collective();
    Admin::new(key, c, relay.clone(), Identity::generate(random()))
}

/// `name` joins as a `role` with an invite, the admin approves it
fn join(admin: &Admin, role: Role, name: &str) -> Member {
    let invite = admin.invite(role, Some(name), Duration::from_secs(60)).unwrap();
    let me = Identity::generate(random());
    let (i, n) = (me.clone(), name.to_string());
    let t = thread::spawn(move || admin::join(&i, &invite, &n, &|_| {}, Duration::from_secs(30)));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let p = admin.pending().unwrap();
        if let Some(p) = p.iter().find(|p| p.name == name) {
            assert_eq!(p.role, role);
            break;
        }
        assert!(Instant::now() < deadline, "no join request");
        thread::sleep(Duration::from_millis(50));
    }
    let cert = admin.approve(name).unwrap();
    assert_eq!((cert.name.as_str(), cert.role), (name, role));
    let m = t.join().unwrap().unwrap();
    assert_eq!(m.cert().unwrap(), cert);
    (me, m)
}

/// The admin's own client, with the certificate it signs itself
fn own_client(admin: &Admin, name: &str) -> Member {
    (admin.me.clone(), admin.own_client(name).unwrap())
}

/// Echoes every stream of service "echo"
fn echo_server(node: Arc<Node>) {
    thread::spawn(move || {
        while let Ok(inc) = node.accept() {
            assert_eq!(inc.service, "echo");
            thread::spawn(move || {
                let s = inc.stream;
                let mut buf = vec![0; 65536];
                loop {
                    match (&s).read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if (&s).write_all(&buf[..n]).is_err() {
                                return;
                            }
                        }
                    }
                }
                let _ = s.close(Duration::from_secs(10));
            });
        }
    });
}

/// Sends `size` bytes to the echo service and checks they come back
fn echo(node: &Node, to: &str, size: usize) {
    let s = Arc::new(node.connect(to, "echo").unwrap());
    let data: Vec<u8> = (0..size).map(|i| (i * 31 + i / 7) as u8).collect();
    let w = s.clone();
    let d = data.clone();
    let writer = thread::spawn(move || {
        (&*w).write_all(&d).unwrap();
        w.finish();
    });
    let mut got = Vec::new();
    (&*s).read_to_end(&mut got).unwrap();
    writer.join().unwrap();
    assert_eq!(got.len(), data.len());
    assert!(got == data, "echoed data differs");
}

fn path_to(node: &Node, name: &str) -> Option<PathAddr> {
    node.status()
        .unwrap()
        .peers
        .into_iter()
        .find(|p| p.name == name)
        .and_then(|p| p.path)
}

fn wait_for(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn collective_end_to_end() {
    let relay_key = Identity::generate(random());

    // the relay's address is known before the collective: bind it first
    // on a port picked here, then make the collective and start it
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let relay_addr = RelayAddr {
        key: relay_key.public,
        addr: format!("127.0.0.1:{port}"),
    };
    let first = founder(&relay_addr);
    let relay = Relay::start(collective_relay::Config {
        key: relay_key,
        collectives: vec![first.collective],
        listen: vec![format!("127.0.0.1:{port}").parse::<SocketAddr>().unwrap()],
        state: Some(tmp("relay").join("state.json")),
        log: Some(Arc::new(|m: &str| eprintln!("[relay] {m}"))),
    })
    .unwrap();

    // a service and two clients, by invite
    let ma = join(&first, Role::Service, "a");
    let mb = join(&first, Role::Client, "b");
    let mc = join(&first, Role::Client, "c");

    let a = Arc::new(start(&ma, "a", true));
    echo_server(a.clone());
    let b = start(&mb, "b", true);
    // c never goes direct: everything through the relay
    let c = start(&mc, "c", false);
    assert_eq!((a.role(), b.role()), (Role::Service, Role::Client));

    wait_for("registrations", Duration::from_secs(10), || {
        [&*a, &b, &c].iter().all(|n| n.status().unwrap().relay)
    });
    // the directory: the services only
    let names: Vec<String> = admin::services(&mb.0, &mb.1)
        .unwrap()
        .into_iter()
        .map(|(c, _)| c.name)
        .collect();
    assert_eq!(names, vec!["a".to_string()]);

    // b to a: a direct path
    echo(&b, "a", 3 << 20);
    wait_for("a direct path", Duration::from_secs(10), || {
        path_to(&b, "a").is_some_and(|p| p.is_direct())
    });

    // c to a: through the relay
    echo(&c, "a", 1 << 20);
    assert_eq!(path_to(&c, "a"), Some(PathAddr::Relay));

    // many streams at once
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let b = &b;
            thread::scope(|s| s.spawn(move || echo(b, "a", 100_000)).join().unwrap())
        })
        .collect();
    drop(handles);

    // by key too
    echo(&b, &a.key().to_string(), 1000);

    // nobody by that name; a client isn't one to reach; a service opens
    // nothing
    assert!(b.connect("nobody", "echo").is_err());
    assert!(b.connect("c", "echo").is_err());
    assert!(b.connect(&c.key().to_string(), "echo").is_err());
    assert!(a.connect("a", "echo").is_err());

    // a service let in with a certificate for its key, nothing else
    let id_d = Identity::generate(random());
    let cert_d = first.certify(Role::Service, id_d.public, "d", 0).unwrap();
    let trust = first.state().unwrap().trust;
    let md = (id_d, Membership::new(&cert_d, relay_addr.clone(), &trust));
    let d = Arc::new(start(&md, "d", true));
    echo_server(d.clone());
    wait_for("d registered", Duration::from_secs(10), || d.status().unwrap().relay);
    echo(&b, "d", 10_000);

    // the admin's own client
    let madmin = own_client(&first, "admin");
    let ad = start(&madmin, "admin", true);
    echo(&ad, "a", 10_000);

    // revoking c: its session goes, it can't come back
    first.revoke("c").unwrap();
    wait_for("c cut off", Duration::from_secs(10), || {
        path_to(&a, "c").is_none()
    });
    assert!(c.connect("a", "echo").is_err());

    // a second admin, who removes the founder: what the founder signed is
    // signed again by the second, and still works; the founder can't do
    // anything now
    let second = Admin::new(
        AdminKey::generate(random()),
        first.collective,
        relay_addr.clone(),
        Identity::generate(random()),
    );
    first.add_admin(second.key.public).unwrap();
    second.remove_admin(first.key.public).unwrap();
    assert!(first.invite(Role::Client, None, Duration::from_secs(60)).is_err());
    let st = second.state().unwrap();
    assert_eq!(st.trust.admins_seq(), 2);
    for cert in st.certs.iter().filter(|c| st.trust.check(c, now_ms()).is_ok()) {
        assert_eq!(cert.signer, second.key.public, "{} not signed again", cert.name);
    }
    // the sessions signed by the founder went; they come again
    let retry = |n: &Node, to: &str| {
        wait_for("a session again", Duration::from_secs(15), || {
            n.connect(to, "echo").is_ok()
        });
        echo(n, to, 10_000);
    };
    retry(&b, "a");
    retry(&b, "d");
    // a new client, let in by the second admin
    let me = join(&second, Role::Client, "e");
    let e = start(&me, "e", true);
    echo(&e, "a", 10_000);

    // another app: its own collective, its own admin, served by the same
    // relay from now on; its members run next to those of the first
    // the same names: each collective has its own
    let other = founder(&relay_addr);
    let cx = other.collective;
    assert!(!answers(&relay_addr, &cx), "the relay answers for a collective it doesn't serve");
    relay.serve(cx);
    wait_for("the second collective served", Duration::from_secs(5), || answers(&relay_addr, &cx));
    let mx = join(&other, Role::Service, "a");
    let my = join(&other, Role::Client, "b");
    let x = Arc::new(start(&mx, "x", true));
    echo_server(x.clone());
    let y = start(&my, "y", true);
    wait_for("registrations", Duration::from_secs(10), || {
        [&*x, &y].iter().all(|n| n.status().unwrap().relay)
    });
    assert_ne!(x.port(), a.port());
    // "a" in y's collective is x
    let s = y.connect("a", "echo").unwrap();
    assert_eq!(s.peer().key, x.key());
    drop(s);
    echo(&y, "a", 200_000);
    // a member of the other collective: unknown, by name or key
    assert!(y.connect(&a.key().to_string(), "echo").is_err());
    assert!(b.connect(&x.key().to_string(), "echo").is_err());
    let names = |n: &Node| -> Vec<String> {
        let mut v: Vec<String> = n.status().unwrap().peers.into_iter().map(|p| p.key.to_string()).collect();
        v.sort();
        v
    };
    assert!(!names(&y).contains(&a.key().to_string()) && !names(&y).contains(&b.key().to_string()));
    assert!(!names(&b).contains(&x.key().to_string()));
    // the first collective still works
    echo(&b, "a", 10_000);

    // no longer served: its sessions with the relay end
    relay.unserve(cx);
    wait_for("the second collective's relay sessions gone", Duration::from_secs(10), || {
        !x.status().unwrap().relay && !y.status().unwrap().relay
    });
    assert!(a.status().unwrap().relay);

    drop((y, x, e, ad, d, c, b, a));
    drop(relay);
}

/// Whether the relay answers an init for `collective`
fn answers(relay: &RelayAddr, collective: &CollectiveId) -> bool {
    use collective::noise::{self, Initiating, Kind};
    let me = Identity::generate(random());
    let (msg1, _) = Initiating::start(&me, &relay.key, &noise::prologue(Kind::Relay, collective), random()).unwrap();
    let hint = noise::relay_hint(&relay.key, collective);
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    s.send_to(&collective::wire::relay_init(1, &hint, &msg1), &relay.addr).unwrap();
    let mut buf = [0; 1500];
    s.recv(&mut buf).is_ok_and(|n| matches!(collective::wire::parse_packet(&buf[..n]), Some(collective::wire::Packet::Resp { .. })))
}
