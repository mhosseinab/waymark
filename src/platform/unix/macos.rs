use super::{Process, ProcessSample, Socket, SocketSample};
#[cfg(target_os = "macos")]
use crate::ownership::Report;
use crate::ownership::{Owner, Transport, matches_port};
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
};
#[cfg(target_os = "macos")]
use std::{process::Command, time::Duration};

#[cfg(target_os = "macos")]
pub(super) const SOURCE: &str = "macOS ps + lsof (processes permitted by the OS)";

#[cfg(target_os = "macos")]
pub(super) fn processes() -> Result<ProcessSample, String> {
    let output = crate::command::output(
        Command::new("/bin/ps")
            .args(["-ww", "-axo", "pid=,ppid=,lstart=,comm="])
            .env("LC_ALL", "C"),
        Duration::from_secs(3),
        8 * 1024 * 1024,
    )
    .map_err(|error| format!("ps: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "ps: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    parse_processes(&String::from_utf8_lossy(&output.stdout))
}

fn parse_processes(text: &str) -> Result<ProcessSample, String> {
    let mut sample = ProcessSample::default();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let (fields, command) = fields_and_tail(line, 7).ok_or("Unrecognized ps process row")?;
        let pid = fields[0].parse().map_err(|_| "Invalid ps PID")?;
        let parent = fields[1].parse().map_err(|_| "Invalid ps parent PID")?;
        if command.is_empty() {
            return Err("Missing ps process name".into());
        }
        let name = Path::new(command).file_name().map_or_else(
            || command.to_owned(),
            |name| name.to_string_lossy().into_owned(),
        );
        // These short-lived children are this collector's own measurements.
        // Including them would create ps/lsof start/stop noise every poll.
        if parent == std::process::id() && matches!(name.as_str(), "ps" | "lsof") {
            continue;
        }
        sample.listed.insert(pid);
        sample.processes.insert(
            pid,
            Process {
                name,
                parent,
                generation: fields[2..7].join(" "),
            },
        );
        if sample.processes.len() > 65_536 {
            return Err("More than 65,536 processes; collection stopped".into());
        }
    }
    if sample.processes.is_empty() {
        return Err("ps returned no visible processes".into());
    }
    Ok(sample)
}

fn fields_and_tail(mut text: &str, count: usize) -> Option<(Vec<&str>, &str)> {
    let mut fields = Vec::with_capacity(count);
    for _ in 0..count {
        text = text.trim_start();
        let boundary = text.find(char::is_whitespace)?;
        fields.push(&text[..boundary]);
        text = &text[boundary..];
    }
    Some((fields, text.trim()))
}

#[cfg(target_os = "macos")]
pub(super) fn sockets(processes: &HashMap<u32, Process>) -> Result<SocketSample, String> {
    let output = crate::command::output(
        Command::new("/usr/sbin/lsof")
            .args(["-nP", "-a", "-iTCP", "-sTCP:ESTABLISHED", "-F0pcfnT"])
            .env("LC_ALL", "C"),
        Duration::from_secs(4),
        16 * 1024 * 1024,
    )
    .map_err(|error| format!("lsof: {error}"))?;
    // lsof returns 1 for an empty selection as well as errors. Only an empty
    // result without diagnostic text is a successful empty TCP snapshot.
    let empty_selection =
        output.status.code() == Some(1) && output.stdout.is_empty() && output.stderr.is_empty();
    if !output.status.success() && !empty_selection {
        return Err(format!(
            "lsof: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let mut sample = parse_lsof(&output.stdout, processes)?;
    // ps and lsof are separate snapshots. Recheck process generations so a
    // reused PID cannot inherit the earlier application's name.
    let current = self::processes()?;
    sample.sockets = sample
        .sockets
        .into_iter()
        .map(|mut socket| {
            if current
                .processes
                .get(&socket.pid)
                .is_none_or(|record| record.generation != socket.generation)
            {
                socket.generation.clear();
            }
            socket
        })
        .collect();
    if !output.stderr.is_empty() {
        sample.note = "visible owners only • lsof reported restricted access".into();
    }
    Ok(sample)
}

#[derive(Default)]
struct FileRow {
    endpoints: Option<(String, String)>,
    established: bool,
}

fn parse_lsof(bytes: &[u8], processes: &HashMap<u32, Process>) -> Result<SocketSample, String> {
    let mut sockets = HashSet::new();
    let mut pid = None;
    let mut row = FileRow::default();
    let mut unknown = 0;
    let mut files = 0usize;
    let flush = |pid: Option<u32>,
                 row: &mut FileRow,
                 sockets: &mut HashSet<Socket>,
                 unknown: &mut usize| {
        let current = std::mem::take(row);
        if current.established
            && let (Some(pid), Some((local, remote))) = (pid, current.endpoints)
        {
            let generation = processes
                .get(&pid)
                .map_or_else(String::new, |p| p.generation.clone());
            if generation.is_empty() {
                *unknown += 1;
            }
            sockets.insert(Socket {
                pid,
                generation,
                local,
                remote,
            });
        }
    };
    for field in bytes.split(|byte| *byte == 0) {
        // lsof separates process/file sets with newlines even in -F0 mode.
        let field = field.strip_prefix(b"\n").unwrap_or(field);
        let Some((&tag, value)) = field.split_first() else {
            continue;
        };
        let value = String::from_utf8_lossy(value);
        match tag {
            b'p' => {
                flush(pid, &mut row, &mut sockets, &mut unknown);
                pid = Some(value.trim().parse().map_err(|_| "Invalid lsof PID")?);
            }
            b'f' => {
                if pid.is_none() {
                    return Err("lsof file record has no process owner".into());
                }
                files += 1;
                flush(pid, &mut row, &mut sockets, &mut unknown);
            }
            b'n' => {
                if let Some((local, remote)) = value.split_once("->") {
                    row.endpoints = Some((
                        normalize_endpoint(local).ok_or("Invalid lsof local endpoint")?,
                        normalize_endpoint(remote).ok_or("Invalid lsof remote endpoint")?,
                    ));
                }
            }
            b'T' if value == "ST=ESTABLISHED" => row.established = true,
            _ => {}
        }
    }
    flush(pid, &mut row, &mut sockets, &mut unknown);
    if bytes.iter().any(|byte| !byte.is_ascii_whitespace()) && pid.is_none() {
        return Err("Unrecognized lsof field output".into());
    }
    if files > 0 && sockets.is_empty() {
        return Err("lsof returned TCP records without readable established endpoints".into());
    }
    let note = if unknown == 0 {
        "visible owners only".into()
    } else {
        format!("visible owners only • {unknown} process names unavailable")
    };
    Ok(SocketSample { sockets, note })
}

fn normalize_endpoint(text: &str) -> Option<String> {
    let (address, port) = text.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    if address.starts_with('[') {
        let address = address.strip_prefix('[')?.strip_suffix(']')?;
        let (ip, scope) = address
            .split_once('%')
            .map_or((address, None), |(ip, scope)| (ip, Some(scope)));
        let ip: Ipv6Addr = ip.parse().ok()?;
        if let Some(scope) = scope {
            if scope.is_empty()
                || !scope
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
            {
                return None;
            }
            return Some(format!("[{ip}%{scope}]:{port}"));
        }
        Some(format!("[{ip}]:{port}"))
    } else {
        let ip: Ipv4Addr = address.parse().ok()?;
        Some(format!("{ip}:{port}"))
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn port_owners(transport: Transport, port: u16) -> Result<Report, String> {
    let mut command = Command::new("/usr/sbin/lsof");
    command.args(["-nP", "-F0pcfn"]);
    if transport == Transport::Tcp {
        command.args(["-a", "-sTCP:LISTEN"]);
    }
    command.arg(format!("-i{}:{port}", transport.label()));
    lookup(&mut command, Some((transport, port)))
}

#[cfg(target_os = "macos")]
pub(crate) fn file_owners(path: &Path, _file: &std::fs::Metadata) -> Result<Report, String> {
    let path = path
        .canonicalize()
        .map_err(|error| format!("Cannot resolve file: {error}"))?;
    lookup(
        Command::new("/usr/sbin/lsof")
            .args(["-nP", "-F0pcfn", "--"])
            .arg(path),
        None,
    )
}

#[cfg(target_os = "macos")]
fn lookup(command: &mut Command, port: Option<(Transport, u16)>) -> Result<Report, String> {
    let output = crate::command::output(
        command.env("LC_ALL", "C"),
        Duration::from_secs(5),
        8 * 1024 * 1024,
    )
    .map_err(|error| format!("lsof: {error}"))?;
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    let empty =
        output.status.code() == Some(1) && output.stdout.is_empty() && diagnostic.is_empty();
    if !output.status.success() && !empty {
        return Err(format!(
            "lsof failed ({}): {}",
            output.status,
            diagnostic.trim()
        ));
    }
    let mut scope = "macOS lsof · processes visible to Waymark".to_owned();
    if !diagnostic.is_empty() {
        scope.push_str(" · lsof reported warnings");
    }
    Ok(Report {
        owners: parse_owners(&output.stdout, port)?,
        scope,
    })
}

fn parse_owners(data: &[u8], port: Option<(Transport, u16)>) -> Result<Vec<Owner>, String> {
    let mut owners = Vec::new();
    let mut pid = None;
    let mut name = String::new();
    let mut filtered_udp = false;
    for field in data.split(|byte| *byte == 0) {
        let field = field.strip_prefix(b"\n").unwrap_or(field);
        let Some((&tag, value)) = field.split_first() else {
            continue;
        };
        let value = String::from_utf8_lossy(value);
        match tag {
            b'p' => {
                pid = Some(value.parse().map_err(|_| "Invalid lsof PID")?);
                name = "Unknown process".into();
            }
            b'c' if !value.is_empty() => name = value.into_owned(),
            b'f' if port.is_none() => owners.push(Owner {
                pid: pid.ok_or("Missing lsof process owner")?,
                name: name.clone(),
                endpoint: String::new(),
            }),
            b'n' if let Some((transport, port)) = port => {
                let (local, remote) = value.split_once("->").unwrap_or((&value, ""));
                let pid = pid.ok_or("Missing lsof process owner")?;
                if transport == Transport::Udp
                    && !remote.is_empty()
                    && matches_port(remote, port)
                    && !matches_port(local, port)
                {
                    // lsof may select this socket by its peer's port.
                    filtered_udp = true;
                    continue;
                }
                if !matches_port(local, port) || (transport == Transport::Tcp && !remote.is_empty())
                {
                    continue;
                }
                owners.push(Owner {
                    pid,
                    name: name.clone(),
                    endpoint: normalize_endpoint(local).unwrap_or_else(|| local.to_owned()),
                });
            }
            _ => {}
        }
    }
    if !data.is_empty() && owners.is_empty() && !filtered_udp {
        return Err("lsof returned records without readable ownership details.".into());
    }
    Ok(owners)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ownership_distinguishes_listen_addresses_and_file_records() {
        let tcp = b"p42\0cMy App\0\nf3\0n*:8080\0\nf4\0n[::1]:8080\0\n";
        let owners = parse_owners(tcp, Some((Transport::Tcp, 8080))).unwrap();
        assert_eq!(owners[0].name, "My App");
        assert_eq!(owners[0].endpoint, "*:8080");
        assert_eq!(owners[1].endpoint, "[::1]:8080");
        let file = b"p23\0cWriter\0\nf9\0n/tmp/my file\n.txt\0\n";
        assert_eq!(parse_owners(file, None).unwrap()[0].pid, 23);
        assert!(parse_owners(b"broken", None).is_err());
    }

    #[test]
    fn udp_ownership_matches_the_local_port_on_bound_and_connected_sockets() {
        let data = b"p42\0cReceiver\0\nf3\0n*:5353\0\nf4\0n[::1]:5353->[::1]:9000\0\np23\0cSender\0\nf8\0n127.0.0.1:9000->127.0.0.1:5353\0\n";
        let owners = parse_owners(data, Some((Transport::Udp, 5353))).unwrap();
        assert_eq!(owners.len(), 2);
        assert_eq!(owners[0].endpoint, "*:5353");
        assert_eq!(owners[1].endpoint, "[::1]:5353");
        assert!(owners.iter().all(|owner| owner.pid == 42));
        let peer_only = b"p23\0cSender\0\nf8\0n127.0.0.1:9000->127.0.0.1:5353\0\n";
        assert!(
            parse_owners(peer_only, Some((Transport::Udp, 5353)))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn ps_preserves_names_with_spaces_and_process_start_time() {
        let sample = parse_processes("   42     1 Sun Dec 13 12:34:56 2026 /Applications/My App.app/Contents/MacOS/My App\n 77 42 Sun Dec 13 12:35:00 2026 /usr/bin/helper\n").unwrap();
        assert_eq!(sample.processes[&42].name, "My App");
        assert_eq!(sample.processes[&42].generation, "Sun Dec 13 12:34:56 2026");
        assert_eq!(sample.processes[&77].parent, 42);
        assert!(parse_processes("error: permission denied").is_err());
    }

    #[test]
    fn ps_hides_only_our_known_collector_children() {
        let parent = std::process::id();
        let text = format!(
            "42 {parent} Sun Dec 13 12:34:56 2026 /bin/ps\n43 {parent} Sun Dec 13 12:34:56 2026 /usr/sbin/lsof\n44 {parent} Sun Dec 13 12:34:56 2026 /usr/bin/worker\n45 1 Sun Dec 13 12:34:56 2026 /bin/ps\n"
        );
        let sample = parse_processes(&text).unwrap();
        assert_eq!(sample.processes.len(), 2);
        assert!(!sample.listed.contains(&42));
        assert!(!sample.listed.contains(&43));
        assert!(sample.processes.contains_key(&44));
        assert!(sample.processes.contains_key(&45));
    }

    #[test]
    fn lsof_null_fields_handle_ipv4_ipv6_and_multiple_descriptors() {
        let data = b"p42\0cMy App\0\nf3\0n127.0.0.1:1234->127.0.0.1:443\0TST=ESTABLISHED\0\nf4\0TST=ESTABLISHED\0n[::1]:5000->[::1]:6000\0\nf5\0n127.0.0.1:80\0TST=LISTEN\0\n";
        let processes = parse_processes("42 1 Sun Dec 13 12:34:56 2026 My App\n").unwrap();
        let sample = parse_lsof(data, &processes.processes).unwrap();
        assert_eq!(sample.sockets.len(), 2);
        assert!(
            sample
                .sockets
                .iter()
                .any(|socket| socket.pid == 42 && socket.remote == "127.0.0.1:443")
        );
        assert!(
            sample
                .sockets
                .iter()
                .any(|socket| socket.local == "[::1]:5000")
        );
        assert!(parse_lsof(b"", &HashMap::new()).unwrap().sockets.is_empty());
        assert!(parse_lsof(b"permission denied", &HashMap::new()).is_err());
        assert!(
            parse_lsof(
                b"p42\0f3\0n127.0.0.1:1234->127.0.0.1:443\0",
                &HashMap::new()
            )
            .is_err()
        );
    }

    #[test]
    fn scoped_ipv6_and_bad_endpoints() {
        assert_eq!(
            normalize_endpoint("[fe80::1%en0]:443").as_deref(),
            Some("[fe80::1%en0]:443")
        );
        assert_eq!(
            normalize_endpoint("127.0.0.1:443").as_deref(),
            Some("127.0.0.1:443")
        );
        assert!(normalize_endpoint("[::1]:notaport").is_none());
        assert!(normalize_endpoint("*:443").is_none());
        assert!(normalize_endpoint("[fe80::1%bad scope]:443").is_none());
    }
}
