//! Read-only process and connected-TCP snapshots for Linux and macOS.
//!
//! These are observations, not a packet capture. In particular, disappearance
//! from a snapshot does not prove that the local application closed a socket.
use crate::*;

#[path = "administrator.rs"]
pub(crate) mod administrator;
pub(crate) use administrator::elevated;
#[path = "desktop.rs"]
mod desktop;
pub use desktop::*;
pub(crate) use platform::{file_owners, port_owners};

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod platform;

// Compile both parsers in Linux tests, even though only one collector runs.
#[cfg(all(test, not(target_os = "macos")))]
#[path = "macos.rs"]
mod macos_parser_tests;

pub(super) const SAMPLE_INTERVAL: Duration = Duration::from_millis(750);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Process {
    name: String,
    parent: u32,
    // Linux start ticks / macOS lstart distinguish most PID reuse. macOS ps
    // reports seconds, so two generations within one second remain ambiguous.
    generation: String,
}

#[derive(Default)]
pub(super) struct ProcessSample {
    processes: HashMap<u32, Process>,
    // Preserve records across a transient access error instead of inventing an
    // exit/start pair. A PID disappearing from this set is no longer visible.
    listed: HashSet<u32>,
    restricted: usize,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Socket {
    pid: u32,
    generation: String,
    local: String,
    remote: String,
}

pub(super) struct SocketSample {
    sockets: HashSet<Socket>,
    note: String,
}

fn names(processes: &HashMap<u32, Process>) -> Processes {
    processes
        .iter()
        .map(|(&pid, p)| (pid, (p.name.clone(), p.parent)))
        .collect()
}

fn socket_entry(socket: &Socket, processes: &HashMap<u32, Process>, op: &str) -> Entry {
    let app = processes
        .get(&socket.pid)
        .filter(|p| p.generation == socket.generation)
        .map_or("Unknown / restricted", |p| p.name.as_str());
    let mut entry = Entry::new(
        "Network",
        app,
        socket.pid,
        op,
        socket.remote.clone(),
        "Observed",
    );
    entry.detail = format!(
        "Local endpoint: {}\nRemote endpoint: {}\nSource: {}\n\nConnected TCP snapshots, normally every 750 ms. Short-lived connections can be missed. Permissions can hide processes and socket ownership. These observations do not establish connection direction, transmitted bytes, DNS names, or HTTP content. A socket no longer observed may have closed, changed state, or become inaccessible.",
        socket.local,
        socket.remote,
        platform::SOURCE
    );
    entry
}

/// A point-in-time snapshot for `--snapshot`; no GUI or privileged changes.
pub fn snapshot() -> Result<(Processes, Vec<Entry>), String> {
    let sample = platform::processes()?;
    let sockets = platform::sockets(&sample.processes)?;
    let mut entries: Vec<_> = sockets
        .sockets
        .iter()
        .map(|socket| socket_entry(socket, &sample.processes, "TCP active"))
        .collect();
    entries.sort_by(|a, b| (a.pid, &a.target, &a.detail).cmp(&(b.pid, &b.target, &b.detail)));
    Ok((names(&sample.processes), entries))
}

pub fn watch(tx: Sender<Msg>) {
    let mut previous_processes = HashMap::<u32, Process>::new();
    let mut previous_sockets = HashSet::new();
    let mut first_process_sample = true;
    let mut first_socket_sample = true;
    loop {
        let started = std::time::Instant::now();
        let mut sample = match platform::processes() {
            Ok(sample) => sample,
            Err(error) => {
                if tx
                    .send(Msg::Status(1, format!("Processes unavailable: {error}")))
                    .is_err()
                {
                    return;
                }
                thread::sleep(Duration::from_secs(2));
                continue;
            }
        };
        for (&pid, record) in &previous_processes {
            if sample.listed.contains(&pid) && !sample.processes.contains_key(&pid) {
                sample.processes.insert(pid, record.clone());
            }
        }
        if tx.send(Msg::Snapshot(names(&sample.processes))).is_err() {
            return;
        }
        if !first_process_sample {
            for entry in process_changes(&previous_processes, &sample.processes) {
                if tx.send(Msg::Event(entry)).is_err() {
                    return;
                }
            }
        }
        first_process_sample = false;
        match platform::sockets(&sample.processes) {
            Ok(current) => {
                for socket in current.sockets.difference(&previous_sockets) {
                    let op = if first_socket_sample {
                        "TCP active"
                    } else {
                        "TCP observed"
                    };
                    if tx
                        .send(Msg::Event(socket_entry(socket, &sample.processes, op)))
                        .is_err()
                    {
                        return;
                    }
                }
                for socket in previous_sockets.difference(&current.sockets) {
                    if tx
                        .send(Msg::Event(socket_entry(
                            socket,
                            &previous_processes,
                            "TCP no longer observed",
                        )))
                        .is_err()
                    {
                        return;
                    }
                }
                previous_sockets = current.sockets;
                first_socket_sample = false;
                let restricted = if sample.restricted == 0 {
                    String::new()
                } else {
                    format!(" • {} process details restricted", sample.restricted)
                };
                if tx
                    .send(Msg::Status(
                        1,
                        format!("TCP + processes • {}{restricted}", current.note),
                    ))
                    .is_err()
                {
                    return;
                }
            }
            Err(error) => {
                // Preserve the last successful socket baseline. A failed
                // collection must never masquerade as every connection ending.
                if tx
                    .send(Msg::Status(
                        1,
                        format!("Processes live • TCP unavailable: {error}"),
                    ))
                    .is_err()
                {
                    return;
                }
            }
        }
        previous_processes = sample.processes;
        thread::sleep(
            SAMPLE_INTERVAL
                .saturating_sub(started.elapsed())
                .max(Duration::from_millis(50)),
        );
    }
}

fn process_changes(old: &HashMap<u32, Process>, current: &HashMap<u32, Process>) -> Vec<Entry> {
    let mut events = Vec::new();
    // Emit an old generation's exit before a replacement's start.
    for (&pid, process) in old {
        if current
            .get(&pid)
            .is_none_or(|new| new.generation != process.generation)
        {
            events.push(Entry::new(
                "Process",
                &process.name,
                pid,
                "No longer observed",
                process.name.clone(),
                "Observed",
            ));
        }
    }
    for (&pid, process) in current {
        if old
            .get(&pid)
            .is_none_or(|old| old.generation != process.generation)
        {
            let parent = current
                .get(&process.parent)
                .map_or("Unknown", |p| p.name.as_str());
            events.push(Entry::new(
                "Process",
                &process.name,
                pid,
                "Started / first observed",
                format!("Parent: {parent} ({})", process.parent),
                "Observed",
            ));
            if process.parent != 0 {
                events.push(Entry::new(
                    "Process",
                    parent,
                    process.parent,
                    "Child observed",
                    format!("{} ({pid})", process.name),
                    "Observed",
                ));
            }
        } else if old.get(&pid).is_some_and(|p| p.name != process.name) {
            events.push(Entry::new(
                "Process",
                &process.name,
                pid,
                "Name changed",
                process.name.clone(),
                "Observed",
            ));
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ownership::Transport;

    #[test]
    fn pid_reuse_emits_both_generations_even_with_the_same_name() {
        let mut old = HashMap::new();
        let original = Process {
            name: "worker".into(),
            parent: 0,
            generation: "100".into(),
        };
        old.insert(42, original.clone());
        let mut current = old.clone();
        current.get_mut(&42).unwrap().generation = "200".into();
        let entries = process_changes(&old, &current);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].op, "No longer observed");
        assert_eq!(entries[1].op, "Started / first observed");
        assert!(process_changes(&old, &old).is_empty());
    }

    #[test]
    fn reparenting_does_not_invent_a_restart() {
        let mut old = HashMap::new();
        old.insert(
            42,
            Process {
                name: "worker".into(),
                parent: 1,
                generation: "100".into(),
            },
        );
        let mut current = old.clone();
        current.get_mut(&42).unwrap().parent = 2;
        assert!(process_changes(&old, &current).is_empty());
    }

    #[test]
    fn live_loopback_has_the_current_process_as_owner() {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect(address).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let sample = platform::processes().unwrap();
        assert!(sample.processes.contains_key(&std::process::id()));
        let sockets = platform::sockets(&sample.processes).unwrap();
        assert!(sockets.sockets.iter().any(|socket| {
            socket.pid == std::process::id()
                && socket.local == client.local_addr().unwrap().to_string()
                && socket.remote == address.to_string()
        }));
        let report = port_owners(Transport::Tcp, address.port()).unwrap();
        assert!(report.owners.iter().any(|owner| {
            owner.pid == std::process::id() && owner.endpoint == address.to_string()
        }));
        let client_address = client.local_addr().unwrap();
        assert!(
            port_owners(Transport::Tcp, client_address.port())
                .unwrap()
                .owners
                .iter()
                .all(|owner| {
                    owner.pid != std::process::id() || owner.endpoint != client_address.to_string()
                })
        );
    }

    #[test]
    fn live_udp_lookup_matches_the_local_port_on_bound_and_connected_sockets() {
        use std::net::UdpSocket;
        let receiver = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let sender = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let local = receiver.local_addr().unwrap();
        let peer = sender.local_addr().unwrap();
        sender.connect(local).unwrap();
        sender.send(b"waymark owner test").unwrap();
        for endpoint in [local, peer] {
            let report = port_owners(Transport::Udp, endpoint.port()).unwrap();
            assert!(report.owners.iter().any(|owner| {
                owner.pid == std::process::id() && owner.endpoint == endpoint.to_string()
            }));
            assert!(
                report.owners.iter().all(|owner| {
                    crate::ownership::matches_port(&owner.endpoint, endpoint.port())
                })
            );
        }
    }
}
