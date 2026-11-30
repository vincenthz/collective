//! A small application on collective (and collective-node, its runtime): a service that echoes, a client that
//! sends it a line, and what an admin does to let them in. Its files are
//! in `COLLECTIVE_DIR`, kept as this app likes: `key` (its identity),
//! `member.json` (its membership), `state.json` (what its node remembers)
//! and, for an admin, `admin.key`.
//!
//! ```text
//! echo found RELAY NAME            a new collective, founded here: an admin
//!                                  and its own client NAME; prints the id
//!                                  the relay must serve
//! echo invite client|service NAME  (an admin) an invite for NAME
//! echo join INVITE NAME            waits for an admin to approve
//! echo pending                     (an admin) the join requests
//! echo approve NAME                (an admin)
//! echo revoke NAME                 (an admin)
//! echo services                    the services, as the relay lists them
//! echo serve                       (a service) echo what clients send
//! echo send NAME                   (a client) a line to service NAME
//! ```
//!
//! `cargo run -p collective-node --example echo -- serve`, and so on.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use collective::cert::{Cert, Role, Trust};
use collective::{AdminKey, Identity, Invite, Membership, RelayAddr, Result};
use collective_node::admin::{self, Admin, INVITE_TTL};
use collective_node::files::{load_admin_key, load_identity, load_membership, save_admin_key, save_identity, save_membership};
use collective_node::os::{now_ms, random};
use collective_node::{Config, Node};

fn main() -> Result<()> {
    let dir = PathBuf::from(
        std::env::var_os("COLLECTIVE_DIR").expect("COLLECTIVE_DIR: where this app keeps its files"),
    );
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["found", relay, name] => found(&dir, relay, name),
        ["invite", role, name] => {
            let role: Role = role.parse()?;
            println!("{}", admin(&dir)?.invite(role, Some(name), INVITE_TTL)?);
            Ok(())
        }
        ["join", invite, name] => {
            let invite: Invite = invite.parse()?;
            let me = identity(&dir)?;
            let waiting = |k: &collective::PublicKey| println!("waiting for an admin to approve {name} ({k})");
            let m = admin::join(&me, &invite, name, &waiting, Duration::from_secs(24 * 3600))?;
            save_membership(&m, &dir.join("member.json"))?;
            println!("{name} is a {} of {}", m.cert()?.role, m.collective);
            Ok(())
        }
        ["pending"] => {
            for p in admin(&dir)?.pending()? {
                println!("{} {} {}", p.name, p.role, p.key);
            }
            Ok(())
        }
        ["approve", name] => {
            let c = admin(&dir)?.approve(name)?;
            println!("{} is a {} now", c.name, c.role);
            Ok(())
        }
        ["revoke", name] => {
            admin(&dir)?.revoke(name)?;
            println!("{name} revoked");
            Ok(())
        }
        ["services"] => {
            let (me, m) = (load_identity(&dir.join("key"))?, load_membership(&dir.join("member.json"))?);
            for (cert, member) in admin::services(&me, &m)? {
                let on = if member.online { "online" } else { "offline" };
                println!("{} {} {on}", cert.name, cert.key);
            }
            Ok(())
        }
        ["serve"] => serve(start(&dir)?),
        ["send", to] => {
            let node = start(&dir)?;
            let mut s = node.connect(to, "echo")?;
            s.write_all(b"hello\n")?;
            s.finish();
            let mut back = String::new();
            s.read_to_string(&mut back)?;
            print!("{} said: {back}", s.peer().name);
            Ok(())
        }
        _ => {
            eprintln!("usage: see the top of examples/echo.rs");
            std::process::exit(2)
        }
    }
}

/// The founder needs no relay to sign its own client: the chain is only
/// itself so far
fn found(dir: &Path, relay: &str, name: &str) -> Result<()> {
    let relay: RelayAddr = relay.parse()?;
    let key = AdminKey::generate(random());
    let me = Identity::generate(random());
    let c = key.collective();
    let cert = Cert::sign(&key, c, Role::Client, me.public, name, 0, now_ms())?;
    save_admin_key(&key, &dir.join("admin.key"), false)?;
    save_identity(&me, &dir.join("key"), false)?;
    save_membership(&Membership::new(&cert, relay, &Trust::new(c)), &dir.join("member.json"))?;
    println!("collective {c}: the relay serves it with `collective-relay add {c}`");
    Ok(())
}

/// This app's identity, made the first time
fn identity(dir: &Path) -> Result<Identity> {
    let path = dir.join("key");
    if !path.exists() {
        save_identity(&Identity::generate(random()), &path, false)?;
    }
    load_identity(&path)
}

/// The admin, from its key and the membership of its own client
fn admin(dir: &Path) -> Result<Admin> {
    let key = load_admin_key(&dir.join("admin.key"))?;
    let m = load_membership(&dir.join("member.json"))?;
    Ok(Admin::new(key, m.collective, m.relay, load_identity(&dir.join("key"))?))
}

fn start(dir: &Path) -> Result<Node> {
    let mut config = Config::new(load_identity(&dir.join("key"))?, load_membership(&dir.join("member.json"))?);
    config.state = Some(dir.join("state.json"));
    config.port = 0;
    Node::start(config)
}

fn serve(node: Node) -> Result<()> {
    println!("{} serving echo", node.name());
    loop {
        let inc = node.accept()?;
        if inc.service != "echo" {
            inc.stream.reset(1);
            continue;
        }
        println!("a stream from {}", inc.peer.name);
        thread::spawn(move || {
            let mut s = inc.stream;
            let mut buf = [0; 4096];
            while let Ok(n @ 1..) = s.read(&mut buf) {
                if s.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
            let _ = s.close(Duration::from_secs(5));
        });
    }
}
