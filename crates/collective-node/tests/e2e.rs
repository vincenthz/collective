//! End-to-end integration tests across all four crypto suites
//! (`Classic25519`, `Classic448`, `Pq768`, `Pq1024`):
//!
//! - a real multi-suite relay, admins, services and clients on localhost;
//! - joining by invite + admin approval, by certificate alone, and as an admin's
//!   own client;
//! - streams over direct UDP (with path upgrade from relay) and relay-only;
//! - fragmented PQ handshakes + stateless anti-amplification cookies over UDP;
//! - access control, revocation, and admin handover (including cross-suite
//!   Ed25519 -> Ed448 / ML-DSA-87 admin migration);
//! - multiple isolated collectives served by one relay (dynamic serve/unserve);
//! - paginated `Directory` and `AdminOp::State` responses exceeding `PAGE_BUDGET`.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use collective::cert::Role;
use collective::control::{AdminOp, FromRelay};
use collective::keys::{AdminKey, CollectiveId, Identity, Suite};
use collective::wire::PathAddr;
use collective::{Membership, RelayAddr};
use collective_node::admin::{self, Admin};
use collective_node::node::{Config, Node};
use collective_node::os::{now_ms, random};
use collective_node::rpc::RelayClient;
use collective_relay::{Relay, RelayKeys};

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

fn pick_port() -> u16 {
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    probe.local_addr().unwrap().port()
}

fn relay_addr_for(keys: &RelayKeys, suite: Suite, port: u16) -> RelayAddr {
    RelayAddr {
        key: keys.id(suite).unwrap(),
        addr: format!("127.0.0.1:{port}"),
    }
}

/// A new collective served by `relay`: its founder's admin key
fn founder(relay: &RelayAddr, admin_suite: Suite, member_suite: Suite) -> Admin {
    let key = AdminKey::generate(admin_suite, random());
    let c = key.collective();
    Admin::new(
        key,
        c,
        relay.clone(),
        Identity::generate(member_suite, random()),
    )
}

/// `name` joins as a `role` with an invite, the admin approves it
fn join(admin: &Admin, role: Role, name: &str) -> Member {
    let suite = admin.me.suite();
    let invite = admin
        .invite_suite(suite, role, Some(name), Duration::from_secs(60))
        .unwrap();
    // Verify text encoding round-trip (compact 32-byte IDs for all suites)
    let encoded = invite.to_string();
    let decoded: collective::Invite = encoded.parse().unwrap();
    assert_eq!(decoded, invite);

    let me = Identity::generate(suite, random());
    let (i, n) = (me.clone(), name.to_string());
    let t = thread::spawn(move || admin::join(&i, &decoded, &n, &|_| {}, Duration::from_secs(30)));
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
    let relay_keys = RelayKeys::generate(random());
    let port = pick_port();
    let relay_addr = relay_addr_for(&relay_keys, Suite::Classic25519, port);
    let first = founder(&relay_addr, Suite::Classic25519, Suite::Classic25519);
    let relay = Relay::start(collective_relay::Config {
        keys: relay_keys.clone(),
        collectives: vec![first.collective],
        listen: vec![format!("127.0.0.1:{port}").parse::<SocketAddr>().unwrap()],
        state: Some(tmp("relay-classic")),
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
    thread::scope(|s| {
        for _ in 0..8 {
            let b = &b;
            s.spawn(move || echo(b, "a", 100_000));
        }
    });

    // by key too
    echo(&b, &a.key().to_string(), 1000);

    // nobody by that name; a client isn't one to reach; a service opens nothing
    assert!(b.connect("nobody", "echo").is_err());
    assert!(b.connect("c", "echo").is_err());
    assert!(b.connect(&c.key().to_string(), "echo").is_err());
    assert!(a.connect("a", "echo").is_err());

    // a service let in with a certificate for its key, nothing else
    let id_d = Identity::generate(Suite::Classic25519, random());
    let cert_d = first
        .certify(Role::Service, id_d.public.clone(), "d", 0)
        .unwrap();
    let trust = first.state().unwrap().trust;
    let md = (id_d, Membership::new(&cert_d, relay_addr.clone(), &trust));
    let d = Arc::new(start(&md, "d", true));
    echo_server(d.clone());
    wait_for("d registered", Duration::from_secs(10), || {
        d.status().unwrap().relay
    });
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
    let second = Admin::with_founder(
        AdminKey::generate(Suite::Classic25519, random()),
        first.collective,
        first.key.public.clone(),
        relay_addr.clone(),
        Identity::generate(Suite::Classic25519, random()),
    );
    first.add_admin(second.key.public.clone()).unwrap();
    second.remove_admin(first.key.id).unwrap();
    assert!(first.invite(Role::Client, None, Duration::from_secs(60)).is_err());
    let st = second.state().unwrap();
    assert_eq!(st.trust.admins_seq(), 2);
    for cert in st
        .certs
        .iter()
        .filter(|c| st.trust.check(c, now_ms()).is_ok())
    {
        assert_eq!(cert.signer, second.key.id, "{} not signed again", cert.name);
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
    let other = founder(&relay_addr, Suite::Classic25519, Suite::Classic25519);
    let cx = other.collective;
    assert!(
        !answers(&relay_addr, &cx, Suite::Classic25519),
        "the relay answers for a collective it doesn't serve"
    );
    relay.serve(cx);
    wait_for("the second collective served", Duration::from_secs(5), || {
        answers(&relay_addr, &cx, Suite::Classic25519)
    });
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
        let mut v: Vec<String> = n
            .status()
            .unwrap()
            .peers
            .into_iter()
            .map(|p| p.key.to_string())
            .collect();
        v.sort();
        v
    };
    assert!(
        !names(&y).contains(&a.key().to_string()) && !names(&y).contains(&b.key().to_string())
    );
    assert!(!names(&b).contains(&x.key().to_string()));
    // the first collective still works
    echo(&b, "a", 10_000);

    // no longer served: its sessions with the relay end
    relay.unserve(cx);
    wait_for(
        "the second collective's relay sessions gone",
        Duration::from_secs(10),
        || !x.status().unwrap().relay && !y.status().unwrap().relay,
    );
    assert!(a.status().unwrap().relay);

    drop((y, x, e, ad, d, c, b, a));
    drop(relay);
}

#[test]
fn all_suites_end_to_end() {
    let relay_keys = RelayKeys::generate(random());
    let port = pick_port();

    // One relay serving four collectives simultaneously: one per suite
    let admins: Vec<(Suite, Admin)> = Suite::ALL
        .iter()
        .map(|&suite| {
            let raddr = relay_addr_for(&relay_keys, suite, port);
            (suite, founder(&raddr, suite, suite))
        })
        .collect();

    let relay = Relay::start(collective_relay::Config {
        keys: relay_keys.clone(),
        collectives: admins.iter().map(|(_, a)| a.collective).collect(),
        listen: vec![format!("127.0.0.1:{port}").parse::<SocketAddr>().unwrap()],
        state: Some(tmp("relay-all-suites")),
        log: Some(Arc::new(|m: &str| eprintln!("[relay-all] {m}"))),
    })
    .unwrap();

    for (suite, admin) in &admins {
        let raddr = relay_addr_for(&relay_keys, *suite, port);
        // Exercises direct UDP Resp for classic suites and stateless Cookie + fragmented Resp for PQ suites
        assert!(
            answers(&raddr, &admin.collective, *suite),
            "relay did not answer for suite {suite}"
        );

        let m_svc = join(admin, Role::Service, "svc");
        let m_dir = join(admin, Role::Client, "dir");
        let m_rel = join(admin, Role::Client, "rel");

        let tag_svc: &'static str = Box::leak(format!("svc-{suite}").into_boxed_str());
        let tag_dir: &'static str = Box::leak(format!("dir-{suite}").into_boxed_str());
        let tag_rel: &'static str = Box::leak(format!("rel-{suite}").into_boxed_str());

        let svc = Arc::new(start(&m_svc, tag_svc, true));
        echo_server(svc.clone());
        let cli_dir = start(&m_dir, tag_dir, true);
        let cli_rel = start(&m_rel, tag_rel, false);

        wait_for("registrations", Duration::from_secs(15), || {
            [&*svc, &cli_dir, &cli_rel]
                .iter()
                .all(|n| n.status().unwrap().relay)
        });

        let dir_names: Vec<String> = admin::services(&m_dir.0, &m_dir.1)
            .unwrap()
            .into_iter()
            .map(|(c, _)| c.name)
            .collect();
        assert_eq!(dir_names, vec!["svc".to_string()]);

        // Direct path (exercises fragmented pqIK + Cookie over loopback UDP for PQ suites)
        echo(&cli_dir, "svc", 512 << 10);
        wait_for("direct path", Duration::from_secs(15), || {
            path_to(&cli_dir, "svc").is_some_and(|p| p.is_direct())
        });

        // Relay-only path (exercises forwarding of fragmented pqIK over relay datagrams)
        echo(&cli_rel, "svc", 256 << 10);
        assert_eq!(path_to(&cli_rel, "svc"), Some(PathAddr::Relay));

        // Revocation cuts off the client on every suite
        admin.revoke("rel").unwrap();
        wait_for("rel cut off", Duration::from_secs(10), || {
            path_to(&svc, "rel").is_none()
        });
        assert!(cli_rel.connect("svc", "echo").is_err());

        drop((cli_rel, cli_dir, svc));
    }

    drop(relay);
}

#[test]
fn cross_suite_admin_migration() {
    let relay_keys = RelayKeys::generate(random());
    let port = pick_port();

    // Collective founded by an Ed25519 admin, with Pq768 members
    let raddr = relay_addr_for(&relay_keys, Suite::Pq768, port);
    let founder_admin = founder(&raddr, Suite::Classic25519, Suite::Pq768);
    let relay = Relay::start(collective_relay::Config {
        keys: relay_keys.clone(),
        collectives: vec![founder_admin.collective],
        listen: vec![format!("127.0.0.1:{port}").parse::<SocketAddr>().unwrap()],
        state: Some(tmp("relay-migration")),
        log: Some(Arc::new(|m: &str| eprintln!("[relay-mig] {m}"))),
    })
    .unwrap();

    let m_svc = join(&founder_admin, Role::Service, "svc");
    let m_cli = join(&founder_admin, Role::Client, "cli");
    let svc = Arc::new(start(&m_svc, "mig-svc", true));
    echo_server(svc.clone());
    let cli = start(&m_cli, "mig-cli", true);

    wait_for("registrations", Duration::from_secs(15), || {
        svc.status().unwrap().relay && cli.status().unwrap().relay
    });
    echo(&cli, "svc", 64 << 10);

    // Ed25519 founder adds an Ed448 admin, who adds an ML-DSA-87 admin,
    // who removes the Ed25519 founder and re-signs every Pq768 member cert with ML-DSA-87!
    let ed448_admin = Admin::with_founder(
        AdminKey::generate(Suite::Classic448, random()),
        founder_admin.collective,
        founder_admin.key.public.clone(),
        raddr.clone(),
        Identity::generate(Suite::Pq768, random()),
    );
    let mldsa_admin = Admin::with_founder(
        AdminKey::generate(Suite::Pq1024, random()),
        founder_admin.collective,
        founder_admin.key.public.clone(),
        raddr.clone(),
        Identity::generate(Suite::Pq768, random()),
    );

    founder_admin.add_admin(ed448_admin.key.public.clone()).unwrap();
    ed448_admin.add_admin(mldsa_admin.key.public.clone()).unwrap();
    mldsa_admin.remove_admin(founder_admin.key.id).unwrap();

    // Ed25519 founder is locked out now
    assert!(
        founder_admin
            .invite(Role::Client, None, Duration::from_secs(60))
            .is_err()
    );
    let st = mldsa_admin.state().unwrap();
    assert_eq!(st.trust.admins_seq(), 3);
    for cert in st
        .certs
        .iter()
        .filter(|c| st.trust.check(c, now_ms()).is_ok())
    {
        assert_eq!(cert.signer, mldsa_admin.key.id);
    }

    // Existing members receive their ML-DSA-87 re-signed certs and reconnect
    wait_for("reconnected after migration", Duration::from_secs(15), || {
        cli.connect("svc", "echo").is_ok()
    });
    echo(&cli, "svc", 64 << 10);

    // A brand-new Pq768 client joins via an invite from the ML-DSA-87 admin,
    // verifying the entire mixed-suite chain (Ed25519 -> Ed448 -> ML-DSA-87)
    let m_new = join(&mldsa_admin, Role::Client, "newcli");
    let new_cli = start(&m_new, "mig-new", true);
    wait_for("newcli registered", Duration::from_secs(15), || {
        new_cli.status().unwrap().relay
    });
    echo(&new_cli, "svc", 64 << 10);

    drop((new_cli, cli, svc));
    drop(relay);
}

#[test]
fn paginated_directory_and_state() {
    let relay_keys = RelayKeys::generate(random());
    let port = pick_port();
    let raddr = relay_addr_for(&relay_keys, Suite::Pq1024, port);
    let admin = founder(&raddr, Suite::Pq1024, Suite::Pq1024);

    let relay = Relay::start(collective_relay::Config {
        keys: relay_keys.clone(),
        collectives: vec![admin.collective],
        listen: vec![format!("127.0.0.1:{port}").parse::<SocketAddr>().unwrap()],
        state: Some(tmp("relay-paginated")),
        log: None,
    })
    .unwrap();

    // Each Pq1024 cert is ~6.3 KiB (ML-KEM-1024 pk + ML-DSA-87 sig).
    // 95 services => ~600 KiB > PAGE_BUDGET (512 KiB), forcing multi-page
    // responses for both AdminOp::State and ToRelay::Directory.
    const COUNT: usize = 95;
    let trust = admin.state().unwrap().trust;
    let mut last_member: Option<(Identity, Membership)> = None;
    for i in 0..COUNT {
        let id = Identity::generate(Suite::Pq1024, random());
        let name = format!("svc-{i:03}");
        let cert = admin
            .certify(Role::Service, id.public.clone(), &name, 0)
            .unwrap();
        let membership = Membership::new(&cert, raddr.clone(), &trust);
        // Register the service cert into the relay via Directory { cert }
        let mut c = RelayClient::connect(&id, &raddr, &admin.collective).unwrap();
        c.request(|req_id| {
            collective::admin::directory(req_id, &cert, Some(&membership.founder), 0)
        })
        .unwrap();
        last_member = Some((id, membership));
    }

    // Confirm raw first page of AdminOp::State has more == true
    let mut c = RelayClient::connect(&admin.me, &raddr, &admin.collective).unwrap();
    match c
        .admin(&admin.key, admin.founder.as_ref(), &AdminOp::State { cursor: 0 })
        .unwrap()
    {
        FromRelay::AdminOk { more, certs, .. } => {
            assert!(more, "expected AdminOp::State to paginate across multiple pages");
            assert!(certs.len() < COUNT);
        }
        other => panic!("unexpected AdminOp::State reply: {other:?}"),
    }

    // Confirm high-level Admin::state() reassembles all COUNT certs
    let st = admin.state().unwrap();
    assert_eq!(st.certs.len(), COUNT);

    // Confirm raw first page of Directory has more == true
    let (id, membership) = last_member.unwrap();
    let cert = membership.cert().unwrap();
    let mut c = RelayClient::connect(&id, &raddr, &admin.collective).unwrap();
    match c
        .request(|req_id| {
            collective::admin::directory(req_id, &cert, Some(&membership.founder), 0)
        })
        .unwrap()
    {
        FromRelay::Directory { more, members, .. } => {
            assert!(more, "expected Directory to paginate across multiple pages");
            assert!(members.len() < COUNT);
        }
        other => panic!("unexpected Directory reply: {other:?}"),
    }

    // Confirm high-level admin::services() fetches and verifies all COUNT services
    let svcs = admin::services(&id, &membership).unwrap();
    assert_eq!(svcs.len(), COUNT);

    drop(relay);
}

#[test]
fn live_ephemeral_rekey_and_conn_flow_control() {
    let port = pick_port();
    let rkeys = RelayKeys::generate(random());
    let suite = Suite::Pq768;
    let raddr = relay_addr_for(&rkeys, suite, port);
    let admin = founder(&raddr, Suite::Classic25519, suite);
    let relay = Relay::start(collective_relay::Config {
        keys: rkeys,
        collectives: vec![admin.collective],
        listen: vec![format!("127.0.0.1:{port}").parse().unwrap()],
        state: None,
        log: Some(log("relay-rekey")),
    })
    .unwrap();

    let svc_member = join(&admin, Role::Service, "svc");
    let cli_member = join(&admin, Role::Client, "cli");

    let mut svc_cfg = config(&svc_member, "svc-rekey", false);
    svc_cfg.rekey_after = Some(Duration::from_millis(600));
    let mut cli_cfg = config(&cli_member, "cli-rekey", false);
    cli_cfg.rekey_after = Some(Duration::from_millis(600));

    let rekey_logs = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let rl = rekey_logs.clone();
    cli_cfg.log = Some(Arc::new(move |m: &str| {
        if m.contains("rekeyed") {
            rl.lock().unwrap().push(m.to_string());
        }
    }));

    let svc = Node::start(svc_cfg).unwrap();
    let cli = Node::start(cli_cfg).unwrap();

    let echo = thread::spawn(move || {
        let mut inc = svc.accept().unwrap();
        let mut buf = [0u8; 32768];
        let mut total = 0usize;
        loop {
            let n = inc.stream.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            inc.stream.write_all(&buf[..n]).unwrap();
            total += n;
        }
        inc.stream.close(Duration::from_secs(10)).unwrap();
        total
    });

    // Wait for registration and directory sync
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if cli.status().unwrap().relay {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    // Stream 5 MiB (> 4 MiB CONN_WINDOW) across multiple live ephemeral re-handshakes
    // on both the relay session and the peer session
    let stream = cli.connect("svc", "echo").unwrap();
    let payload: Vec<u8> = (0..(5 << 20)).map(|i| (i * 31 + i / 251) as u8).collect();
    let payload_send = payload.clone();
    let s_ref = Arc::new(stream);
    let s_write = s_ref.clone();
    let writer = thread::spawn(move || {
        let chunk = 128 * 1024;
        for part in payload_send.chunks(chunk) {
            (&*s_write).write_all(part).unwrap();
            // Spread writes across ~1.5s so multiple 600ms re-handshakes fire mid-stream
            thread::sleep(Duration::from_millis(35));
        }
        s_write.finish();
    });

    let mut back = Vec::with_capacity(payload.len());
    (&*s_ref).read_to_end(&mut back).unwrap();
    writer.join().unwrap();
    assert_eq!(back.len(), payload.len());
    assert!(back == payload);

    let logs = rekey_logs.lock().unwrap().clone();
    assert!(
        logs.iter().any(|l| l.contains("rekeyed relay")),
        "expected relay session rekey, got {logs:?}"
    );
    assert!(
        logs.iter().any(|l| l.contains("rekeyed svc")),
        "expected peer session rekey, got {logs:?}"
    );

    drop(s_ref);
    drop(cli);
    let echoed = echo.join().unwrap();
    assert_eq!(echoed, payload.len());
    drop(relay);
}

#[test]
fn multi_relay_and_http_upgrade_end_to_end() {
    let suite = Suite::Classic25519;
    let r1_keys = RelayKeys::generate(random());
    let r2_keys = RelayKeys::generate(random());
    let p1 = pick_port();
    let p2 = pick_port();
    let r1_addr = relay_addr_for(&r1_keys, suite, p1);
    // Use a hostname for relay 2 to exercise non-blocking async DNS resolution end-to-end
    let r2_addr = RelayAddr {
        key: r2_keys.id(suite).unwrap(),
        addr: format!("localhost:{p2}"),
    };
    let admin = founder(&r1_addr, suite, suite);

    let r1 = Relay::start(collective_relay::Config {
        keys: r1_keys.clone(),
        collectives: vec![admin.collective],
        listen: vec![format!("127.0.0.1:{p1}").parse::<SocketAddr>().unwrap()],
        state: None,
        log: Some(log("r1")),
    })
    .unwrap();
    let r2 = Relay::start(collective_relay::Config {
        keys: r2_keys.clone(),
        collectives: vec![admin.collective],
        listen: vec![format!("127.0.0.1:{p2}").parse::<SocketAddr>().unwrap()],
        state: None,
        log: Some(log("r2")),
    })
    .unwrap();

    // 1) Verify HTTP/1.1 `Upgrade: collective` works over TCP on RelayClient
    let mut http_cli =
        RelayClient::connect_with(&admin.me, &r1_addr, &admin.collective, None, true).unwrap();
    let _ = http_cli
        .admin(&admin.key, admin.founder.as_ref(), &AdminOp::State { cursor: 0 })
        .unwrap();
    drop(http_cli);

    // 2) Verify HTTP `CONNECT` proxy + HTTP/1.1 Upgrade works end-to-end
    let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_thread = thread::spawn(move || {
        if let Ok((mut client, _)) = proxy_listener.accept() {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let end = loop {
                let n = client.read(&mut tmp).unwrap();
                buf.extend_from_slice(&tmp[..n]);
                if let Some(e) = collective_node::http::find_header_end(&buf) {
                    break e;
                }
            };
            let head = std::str::from_utf8(&buf[..end]).unwrap();
            let target = head.split_whitespace().nth(1).unwrap().to_string();
            let trailing = buf[end + 4..].to_vec();
            let mut upstream = std::net::TcpStream::connect(&target).unwrap();
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            if !trailing.is_empty() {
                upstream.write_all(&trailing).unwrap();
            }
            let mut c2 = client.try_clone().unwrap();
            let mut u2 = upstream.try_clone().unwrap();
            let t1 = thread::spawn(move || {
                let _ = std::io::copy(&mut client, &mut upstream);
                let _ = upstream.shutdown(std::net::Shutdown::Both);
            });
            let _ = std::io::copy(&mut u2, &mut c2);
            let _ = t1.join();
        }
    });
    // Use non-loopback target check bypass via direct dial_blocking test on proxy
    let proxy_cfg = collective_node::http::ProxyConfig {
        addr: proxy_addr.to_string(),
        auth_b64: None,
    };
    let mut p_stream = std::net::TcpStream::connect(proxy_addr).unwrap();
    p_stream
        .write_all(&collective_node::http::connect_request(
            &r1_addr.addr,
            proxy_cfg.auth_b64.as_deref(),
        ))
        .unwrap();
    let mut resp = [0u8; 256];
    let n = p_stream.read(&mut resp).unwrap();
    assert_eq!(collective_node::http::parse_status(&resp[..n]), Some(200));
    p_stream
        .write_all(&collective_node::http::upgrade_request(&r1_addr.addr))
        .unwrap();
    let n = p_stream.read(&mut resp).unwrap();
    assert_eq!(collective_node::http::parse_status(&resp[..n]), Some(101));
    drop(p_stream);
    let _ = proxy_thread.join();

    // 3) Multi-relay membership [R1, R2] with HTTP Upgrade enabled on nodes + failover when R1 stops
    let trust = admin.state().unwrap().trust;
    let id_svc = Identity::generate(suite, random());
    let cert_svc = admin
        .certify(Role::Service, id_svc.public.clone(), "svc", 0)
        .unwrap();
    let m_svc = (
        id_svc,
        Membership::with_relays(&cert_svc, vec![r1_addr.clone(), r2_addr.clone()], &trust).unwrap(),
    );
    let id_cli = Identity::generate(suite, random());
    let cert_cli = admin
        .certify(Role::Client, id_cli.public.clone(), "cli", 0)
        .unwrap();
    let m_cli = (
        id_cli,
        Membership::with_relays(&cert_cli, vec![r1_addr.clone(), r2_addr.clone()], &trust).unwrap(),
    );

    let mut svc_cfg = config(&m_svc, "mr-svc", false);
    svc_cfg.http_upgrade = true;
    let mut cli_cfg = config(&m_cli, "mr-cli", false);
    cli_cfg.http_upgrade = true;

    let svc = Arc::new(Node::start(svc_cfg).unwrap());
    echo_server(svc.clone());
    let cli = Node::start(cli_cfg).unwrap();

    wait_for("multi-relay registered", Duration::from_secs(10), || {
        svc.status().unwrap().relay && cli.status().unwrap().relay
    });
    echo(&cli, "svc", 128 << 10);

    // Drop relay 1: relay 2 is still up so echo continues working seamlessly!
    drop(r1);
    thread::sleep(Duration::from_millis(300));
    wait_for("still registered via r2", Duration::from_secs(10), || {
        svc.status().unwrap().relay && cli.status().unwrap().relay
    });
    echo(&cli, "svc", 128 << 10);

    drop((cli, svc, r2));
}

/// Whether the relay answers an init for `collective` on `suite`
/// (handling stateless anti-amplification cookies for fragmented PQ inits)
fn answers(relay: &RelayAddr, collective: &CollectiveId, suite: Suite) -> bool {
    use collective::noise::{self, Kind, RelayInitiator};
    use collective::wire::{self, Packet};

    let me = Identity::generate(suite, random());
    let (msg1, _) = RelayInitiator::start(
        &me,
        relay.key,
        &noise::prologue(Kind::Relay, suite, collective),
        random(),
    )
    .unwrap();
    let hint = noise::relay_hint(&relay.key, collective);
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(400))).unwrap();

    let mut cookie = [0u8; 16];
    for _attempt in 0..2 {
        for pkt in wire::relay_init_packets(suite, 1, &hint, cookie, &msg1) {
            s.send_to(&pkt, &relay.addr).unwrap();
        }
        let mut buf = [0u8; 1500];
        let Ok(n) = s.recv(&mut buf) else {
            return false;
        };
        match wire::parse_packet(&buf[..n]) {
            Some(Packet::Resp { step: 2, .. }) => return true,
            Some(Packet::Cookie {
                receiver: 1,
                cookie: c,
            }) => {
                // Fragmented PQ init received a stateless cookie challenge; resend with cookie
                cookie = c;
            }
            _ => return false,
        }
    }
    false
}
