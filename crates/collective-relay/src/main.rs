//! `collective-relay`: the relay of one or more collectives.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::Arc;
use std::time::Duration;

use collective::keys::{CollectiveId, Suite};
use collective_relay::{Config, DEFAULT_PORT, Relay, RelayKeys, default_listen};

const USAGE: &str = "\
usage: collective-relay COMMAND [OPTIONS]

  keygen                     make the relay's master seed (prints key IDs)
  pubkey [--suite SUITE]     print the relay's key ID for SUITE (default: classic25519)
  pubkey --all               print the relay's key IDs for all suites
  add ID                     serve the collective whose founder ID is ID
  remove ID                  stop serving it (its state is kept)
  list                       the collectives served
  run [--collective ID]...   serve them (those added, and these)
      [--listen ADDR:PORT]...   (default: every address, port 7700)

A running relay picks up what add and remove change.

options:
  --dir DIR                  where the key, the collectives and their state are
                             (default: ~/.config/collective-relay; Windows:
                             %APPDATA%\\collective-relay)
  --suite SUITE              classic25519 | classic448 | pq768 | pq1024
";

fn die(m: impl std::fmt::Display) -> ! {
    eprintln!("collective-relay: {m}");
    exit(1)
}

#[cfg(windows)]
fn default_dir() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| ".".into())
        .join("collective-relay")
}

#[cfg(not(windows))]
fn default_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| ".".into());
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".config"))
        .join("collective-relay")
}

fn load_keys(path: &Path) -> Result<RelayKeys, collective::Error> {
    if let Ok(seed) = collective_node::files::load_seed(path) {
        return Ok(RelayKeys::generate(seed));
    }
    let id = collective_node::files::load_identity(path)?;
    Ok(RelayKeys::from_identity(id))
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut dir = default_dir();
    let mut listen: Vec<SocketAddr> = Vec::new();
    let mut collectives: Vec<CollectiveId> = Vec::new();
    let mut suite: Option<Suite> = None;
    let mut show_all = false;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = std::mem::take(&mut args[i]);
        let mut val = || {
            i += 1;
            args.get_mut(i)
                .map(std::mem::take)
                .unwrap_or_else(|| die(format!("{a} needs a value")))
        };
        match a.as_str() {
            "--dir" => dir = PathBuf::from(val()),
            "--listen" => listen.push(
                val()
                    .parse()
                    .unwrap_or_else(|e| die(format!("--listen: {e}"))),
            ),
            "--collective" => collectives.push(val().parse().unwrap_or_else(|e| die(e))),
            "--suite" => suite = Some(val().parse().unwrap_or_else(|e| die(e))),
            "--all" => show_all = true,
            "-h" | "--help" => {
                print!("{USAGE}");
                return;
            }
            _ => rest.push(a),
        }
        i += 1;
    }
    let key_path = dir.join("key");
    match rest.first().map(String::as_str) {
        Some("keygen") => {
            let seed: [u8; 32] = collective_node::os::random();
            collective_node::files::save_seed(&seed, &key_path, false)
                .unwrap_or_else(|e| die(e));
            let keys = RelayKeys::generate(seed);
            if show_all {
                for s in Suite::ALL {
                    println!("{s}: {}", keys.id(s).unwrap());
                }
            } else {
                let s = suite.unwrap_or(Suite::Classic25519);
                println!("{}", keys.id(s).unwrap());
            }
        }
        Some("pubkey") => {
            let keys = load_keys(&key_path).unwrap_or_else(|e| die(e));
            if show_all {
                for s in Suite::ALL {
                    if let Some(id) = keys.id(s) {
                        println!("{s}: {id}");
                    }
                }
            } else {
                let s = suite.unwrap_or(Suite::Classic25519);
                let id = keys
                    .id(s)
                    .unwrap_or_else(|| die(format!("no relay key for suite {s}")));
                println!("{id}");
            }
        }
        Some(cmd @ ("add" | "remove")) => {
            let id: CollectiveId = rest
                .get(1)
                .unwrap_or_else(|| die(format!("{cmd} needs the collective's ID")))
                .parse()
                .unwrap_or_else(|e| die(e));
            let mut served = read_collectives(&dir).unwrap_or_else(|e| die(e));
            let changed = if cmd == "add" {
                served.insert(id)
            } else {
                served.remove(&id)
            };
            if !changed {
                die(if cmd == "add" {
                    "served already"
                } else {
                    "not served"
                });
            }
            write_collectives(&dir, &served).unwrap_or_else(|e| die(e));
        }
        Some("list") => {
            for id in read_collectives(&dir).unwrap_or_else(|e| die(e)) {
                println!("{id}");
            }
        }
        Some("run") => {
            let keys = load_keys(&key_path)
                .unwrap_or_else(|e| die(format!("{e} (run keygen first)")));
            if listen.is_empty() {
                listen = default_listen(DEFAULT_PORT);
            }
            let flags: BTreeSet<CollectiveId> = collectives.into_iter().collect();
            let mut served = match read_collectives(&dir) {
                Ok(s) => s.union(&flags).copied().collect(),
                Err(e) => {
                    eprintln!("{e}");
                    flags.clone()
                }
            };
            if served.is_empty() {
                eprintln!("no collective served yet: collective-relay add ID");
            }
            let relay = Relay::start(Config {
                keys: keys.clone(),
                collectives: served.iter().copied().collect(),
                listen,
                state: Some(dir.join("state")),
                log: Some(Arc::new(|m: &str| eprintln!("{m}"))),
            })
            .unwrap_or_else(|e| die(e));
            for a in relay.addrs() {
                eprintln!("listening on {a} (udp, tcp)");
            }
            for s in Suite::ALL {
                if let Some(id) = keys.id(s) {
                    eprintln!("relay key ({s}) {id}");
                }
            }
            while relay.running() {
                std::thread::sleep(Duration::from_secs(2));
                // Preserve `served` on transient read errors rather than dropping all collectives
                let Ok(file_ids) = read_collectives(&dir) else {
                    continue;
                };
                let now: BTreeSet<CollectiveId> = file_ids.union(&flags).copied().collect();
                for id in now.difference(&served) {
                    relay.serve(*id);
                }
                for id in served.difference(&now) {
                    relay.unserve(*id);
                }
                served = now;
            }
            die("stopped");
        }
        _ => {
            eprint!("{USAGE}");
            exit(2);
        }
    }
}

fn read_collectives(dir: &Path) -> Result<BTreeSet<CollectiveId>, String> {
    let path = dir.join("collectives");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.parse().map_err(|e| format!("{}: {e}", path.display())))
        .collect()
}

fn write_collectives(dir: &Path, ids: &BTreeSet<CollectiveId>) -> Result<(), String> {
    let text: String = ids.iter().map(|id| format!("{id}\n")).collect();
    collective_node::fsec::write_private(&dir.join("collectives"), text.as_bytes(), true)
}
