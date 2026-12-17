use super::{Process, ProcessSample, Socket, SocketSample};
use crate::ownership::{Owner, Report, Transport, matches_port};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{self, Read},
    net::{Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub(super) const SOURCE: &str = "Linux /proc (current network namespace)";
const MAX_PROCESSES: usize = 65_536;
const MAX_DESCRIPTORS: usize = 1_000_000;
const MAX_TABLE_BYTES: u64 = 16 * 1024 * 1024;

fn read_bounded(path: &Path, limit: u64) -> io::Result<String> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other(format!(
            "{} exceeds the collection limit",
            path.display()
        )));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(super) fn processes() -> Result<ProcessSample, String> {
    let mut sample = ProcessSample::default();
    for entry in fs::read_dir("/proc").map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if sample.listed.len() >= MAX_PROCESSES {
            return Err(format!(
                "More than {MAX_PROCESSES} processes; collection stopped"
            ));
        }
        sample.listed.insert(pid);
        match read_bounded(&entry.path().join("stat"), 64 * 1024) {
            Ok(stat) => {
                if let Some((stat_pid, mut process)) = parse_stat(&stat) {
                    if stat_pid != pid {
                        continue;
                    }
                    // /proc/comm is short. Use the executable's basename when
                    // readable, without collecting command-line secrets.
                    if let Ok(executable) = fs::read_link(entry.path().join("exe"))
                        && let Some(name) = executable.file_name()
                    {
                        process.name = name.to_string_lossy().into_owned();
                    }
                    sample.processes.insert(pid, process);
                } else {
                    sample.restricted += 1;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                sample.listed.remove(&pid); // The process exited during sampling.
            }
            Err(_) => sample.restricted += 1,
        }
    }
    Ok(sample)
}

fn parse_stat(input: &str) -> Option<(u32, Process)> {
    let open = input.find('(')?;
    let close = input.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid = input[..open].trim().parse().ok()?;
    // comm can contain spaces and parentheses; the final ')' ends field 2.
    let tail: Vec<_> = input[close + 1..].split_whitespace().collect();
    let parent = tail.get(1)?.parse().ok()?; // stat field 4 (ppid)
    let started: u64 = tail.get(19)?.parse().ok()?; // stat field 22
    Some((
        pid,
        Process {
            name: input[open + 1..close].to_owned(),
            parent,
            generation: started.to_string(),
        },
    ))
}

#[derive(Debug)]
struct SocketRow {
    inode: u64,
    local: String,
    remote: String,
}

fn endpoint(input: &str, ipv6: bool) -> Option<String> {
    let (address, port) = input.rsplit_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if ipv6 {
        if address.len() != 32 || !address.is_ascii() {
            return None;
        }
        let mut bytes = [0; 16];
        for (index, word) in address.as_bytes().as_chunks::<8>().0.iter().enumerate() {
            let word = u32::from_str_radix(std::str::from_utf8(word).ok()?, 16).ok()?;
            bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_ne_bytes());
        }
        Some(format!("[{}]:{port}", Ipv6Addr::from(bytes)))
    } else {
        if address.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(address, 16).ok()?;
        Some(format!("{}:{port}", Ipv4Addr::from(word.to_ne_bytes())))
    }
}

fn parse_socket_table(
    input: &str,
    ipv6: bool,
    state: Option<&str>,
) -> Result<Vec<SocketRow>, String> {
    let mut lines = input.lines();
    if !lines
        .next()
        .is_some_and(|header| header.contains("local_address"))
    {
        return Err("Unrecognized /proc socket table header".into());
    }
    let mut rows = Vec::new();
    for line in lines.filter(|line| !line.trim().is_empty()) {
        let columns: Vec<_> = line.split_whitespace().collect();
        if columns.len() < 10 {
            return Err("Incomplete /proc socket table row".into());
        }
        if state.is_some_and(|state| columns[3] != state) {
            continue;
        }
        let row = SocketRow {
            inode: columns[9].parse().map_err(|_| "Invalid socket inode")?,
            local: endpoint(columns[1], ipv6).ok_or("Invalid local endpoint")?,
            remote: endpoint(columns[2], ipv6).ok_or("Invalid remote endpoint")?,
        };
        rows.push(row);
    }
    Ok(rows)
}

fn socket_inode(path: &Path) -> Option<u64> {
    let text = path.to_str()?;
    text.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

pub(super) fn sockets(processes: &HashMap<u32, Process>) -> Result<SocketSample, String> {
    socket_sample(processes, Transport::Tcp, Some("01"), None) // TCP_ESTABLISHED
}

fn socket_sample(
    processes: &HashMap<u32, Process>,
    transport: Transport,
    state: Option<&str>,
    port: Option<u16>,
) -> Result<SocketSample, String> {
    let (ipv4, ipv6) = match transport {
        Transport::Tcp => ("/proc/net/tcp", "/proc/net/tcp6"),
        Transport::Udp => ("/proc/net/udp", "/proc/net/udp6"),
    };
    let table = read_bounded(Path::new(ipv4), MAX_TABLE_BYTES)
        .map_err(|error| format!("{ipv4}: {error}"))?;
    let mut rows = parse_socket_table(&table, false, state)?;
    match read_bounded(Path::new(ipv6), MAX_TABLE_BYTES) {
        Ok(table) => rows.extend(parse_socket_table(&table, true, state)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{ipv6}: {error}")),
    }
    if let Some(port) = port {
        rows.retain(|row| matches_port(&row.local, port));
    }
    let wanted: HashSet<_> = rows.iter().map(|row| row.inode).collect();
    if wanted.is_empty() {
        return Ok(SocketSample {
            sockets: HashSet::new(),
            note: "current network namespace".into(),
        });
    }
    let mut owners: HashMap<u64, HashSet<u32>> = HashMap::new();
    let mut descriptor_count = 0;
    let mut restricted = 0;
    for (&pid, process) in processes {
        let root = PathBuf::from(format!("/proc/{pid}"));
        let Ok(descriptors) = fs::read_dir(root.join("fd")) else {
            restricted += 1;
            continue;
        };
        let mut process_inodes = HashSet::new();
        for descriptor in descriptors.flatten() {
            descriptor_count += 1;
            if descriptor_count > MAX_DESCRIPTORS {
                return Err(format!(
                    "More than {MAX_DESCRIPTORS} file descriptors; collection stopped"
                ));
            }
            if let Ok(path) = fs::read_link(descriptor.path())
                && let Some(inode) = socket_inode(&path)
                && wanted.contains(&inode)
            {
                process_inodes.insert(inode);
            }
        }
        // Check generation after walking fds. A PID may have been reused since
        // the process table was sampled.
        if same_generation(&root, process) {
            for inode in process_inodes {
                owners.entry(inode).or_default().insert(pid);
            }
        }
    }
    let mut sockets = HashSet::new();
    let mut unknown = 0;
    for row in rows {
        if let Some(pids) = owners.get(&row.inode) {
            for &pid in pids {
                sockets.insert(Socket {
                    pid,
                    generation: processes[&pid].generation.clone(),
                    local: row.local.clone(),
                    remote: row.remote.clone(),
                });
            }
        } else {
            unknown += 1;
            sockets.insert(Socket {
                pid: 0,
                generation: String::new(),
                local: row.local,
                remote: row.remote,
            });
        }
    }
    let note = if unknown > 0 || restricted > 0 {
        format!(
            "{unknown} unknown {} owners; {restricted} restricted processes",
            transport.label()
        )
    } else {
        "current network namespace".into()
    };
    Ok(SocketSample { sockets, note })
}

fn same_generation(root: &Path, process: &Process) -> bool {
    read_bounded(&root.join("stat"), 64 * 1024)
        .ok()
        .and_then(|stat| parse_stat(&stat))
        .is_some_and(|(_, current)| current.generation == process.generation)
}

pub(crate) fn port_owners(transport: Transport, port: u16) -> Result<Report, String> {
    let sample = processes()?;
    let state = (transport == Transport::Tcp).then_some("0A"); // TCP_LISTEN
    let listeners = socket_sample(&sample.processes, transport, state, Some(port))?;
    let owners = listeners
        .sockets
        .into_iter()
        .map(|socket| Owner {
            pid: socket.pid,
            name: sample
                .processes
                .get(&socket.pid)
                .map_or_else(|| "Unknown process".into(), |process| process.name.clone()),
            endpoint: socket.local,
        })
        .collect();
    Ok(Report {
        owners,
        scope: format!("Linux /proc · {}", listeners.note),
    })
}

pub(crate) fn file_owners(_path: &Path, file: &fs::Metadata) -> Result<Report, String> {
    let sample = processes()?;
    let mut owners = Vec::new();
    let mut restricted = sample.restricted;
    let mut checked = 0;
    for (pid, process) in sample.processes {
        let root = PathBuf::from(format!("/proc/{pid}"));
        let descriptors = match fs::read_dir(root.join("fd")) {
            Ok(descriptors) => descriptors,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                restricted += 1;
                continue;
            }
        };
        let mut incomplete = false;
        for descriptor in descriptors {
            checked += 1;
            if checked > MAX_DESCRIPTORS {
                return Err("File descriptor inspection exceeded its collection limit.".into());
            }
            match descriptor.and_then(|entry| fs::metadata(entry.path())) {
                Ok(fd) if (fd.dev(), fd.ino()) == (file.dev(), file.ino()) => {
                    if same_generation(&root, &process) {
                        owners.push(Owner {
                            pid,
                            name: process.name,
                            endpoint: String::new(),
                        });
                    }
                    break;
                }
                Err(error) if error.kind() != io::ErrorKind::NotFound => incomplete = true,
                _ => {}
            }
        }
        restricted += usize::from(incomplete);
    }
    Ok(Report {
        owners,
        scope: format!(
            "Linux /proc · visible open file descriptors · {restricted} processes could not be fully inspected"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_parses_spaces_and_parentheses_without_losing_starttime() {
        let input = "42 (worker (pool)) S 7 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 12345 0 0";
        let (pid, process) = parse_stat(input).unwrap();
        assert_eq!(pid, 42);
        assert_eq!(process.name, "worker (pool)");
        assert_eq!(process.parent, 7);
        assert_eq!(process.generation, "12345");
    }

    #[test]
    fn ipv4_and_ipv6_use_native_order_words() {
        let ipv4 = format!("{:08X}:01BB", u32::from_ne_bytes([127, 0, 0, 1]));
        assert_eq!(endpoint(&ipv4, false).unwrap(), "127.0.0.1:443");
        let mut bytes = [0u8; 16];
        bytes[15] = 1;
        let mut ipv6 = String::new();
        for bytes in bytes.as_chunks::<4>().0 {
            ipv6.push_str(&format!("{:08X}", u32::from_ne_bytes(*bytes)));
        }
        ipv6.push_str(":01BB");
        assert_eq!(endpoint(&ipv6, true).unwrap(), "[::1]:443");
    }

    #[test]
    fn tables_only_include_established_connections_and_keep_inode() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n0: 0100007F:C001 0100007F:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 91234 1\n1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 91235 1\n";
        let rows = parse_socket_table(table, false, Some("01")).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].inode, 91234);
        assert_eq!(
            parse_socket_table(table, false, Some("0A")).unwrap()[0].inode,
            91235
        );
        assert_eq!(socket_inode(Path::new("socket:[91234]")), Some(91234));
        assert_eq!(socket_inode(Path::new("anon_inode:[eventpoll]")), None);
        assert!(parse_socket_table("permission denied", false, Some("01")).is_err());
    }

    #[test]
    fn file_lookup_finds_an_open_file_through_a_hard_link() {
        let dir = std::env::temp_dir().join(format!("waymark-file-owner-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let original = dir.join("original");
        let alias = dir.join("alias");
        let open = fs::File::create(&original).unwrap();
        fs::hard_link(&original, &alias).unwrap();
        let file = alias.metadata().unwrap();
        let report = file_owners(&alias, &file);
        drop(open);
        let after_close = file_owners(&alias, &file);
        fs::remove_dir_all(dir).unwrap();
        assert!(
            report
                .unwrap()
                .owners
                .iter()
                .any(|owner| owner.pid == std::process::id())
        );
        assert!(
            !after_close
                .unwrap()
                .owners
                .iter()
                .any(|owner| owner.pid == std::process::id())
        );
    }
}
