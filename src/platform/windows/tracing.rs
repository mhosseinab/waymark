use crate::*;
use ferrisetw::{
    UserTrace,
    parser::{Parser, Pointer},
    provider::Provider,
};
use std::{
    net::IpAddr,
    net::SocketAddr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
    sync::{LazyLock, Mutex},
};
pub static SELECTED: AtomicU32 = AtomicU32::new(0);
pub static DROPPED: AtomicU64 = AtomicU64::new(0);
pub type TraceHandle = UserTrace;

pub fn active_description() -> &'static str {
    "ETW active"
}

#[derive(Debug, Copy, Clone, Hash, Eq, PartialEq)]
struct Flow {
    pid: u32,
    protocol: &'static str,
    local: SocketAddr,
    remote: SocketAddr,
}
type Counters = HashMap<Flow, [u64; 2]>;
static FLOWS: LazyLock<Mutex<Counters>> = LazyLock::new(Mutex::default);
fn transfer(id: u16, pid: u32, src: SocketAddr, dst: SocketAddr, size: u32, counts: &mut Counters) {
    let incoming = matches!(id, 11 | 27 | 43 | 59);
    let (local, remote) = if incoming { (dst, src) } else { (src, dst) };
    let flow = Flow {
        pid,
        protocol: if id < 42 { "TCP" } else { "UDP" },
        local,
        remote,
    };
    if counts.len() >= 4096 && !counts.contains_key(&flow) {
        DROPPED.fetch_add(1, Relaxed);
        return;
    }
    counts.entry(flow).or_default()[usize::from(incoming)] += u64::from(size);
}
pub fn drain() -> Vec<Entry> {
    let batch = std::mem::take(&mut *FLOWS.lock().unwrap());
    batch.into_iter().map(|(flow,[sent,received])|{
 let mut e=Entry::new("Network","",flow.pid,&format!("{} transfer",flow.protocol),flow.remote.to_string(),"Observed");
 e.detail=format!("Local: {}\nRemote: {}\nSent: {} bytes\nReceived: {} bytes\n\nETW transfer totals for this sampling interval. No HTTP body is available from these events.",flow.local,flow.remote,sent,received);
 e
 }).collect()
}
pub fn start(tx: mpsc::SyncSender<Entry>) -> Result<TraceHandle, String> {
    let mut trace = UserTrace::new().named(format!("Waymark-{}", std::process::id()));
    for (kind, guid, flags) in [
        ("DNS", "1c95126e-7eea-49a9-a3fe-a378b03ddb4d", 0),
        ("Network", "7dd42a49-5329-4832-8dfd-43d979153a88", 0),
        ("Registry", "70eb4f03-c1de-4f73-a051-33d13d5413bd", 0xff00),
        ("Files", "edd08927-9cc4-4e65-b970-c2560fb5c289", 0x1f90),
    ] {
        let out = tx.clone();
        let mut last_pid = 0;
        let mut paths = HashMap::<usize, String>::new();
        let provider = Provider::by_guid(guid)
            .any(flags)
            .add_callback(move |r, schemas| {
                let mut pid = r.process_id();
                let id = r.event_id();
                if kind == "DNS" && id != 3008 {
                    return;
                }
                let selected = SELECTED.load(Relaxed);
                if matches!(kind, "Registry" | "Files") && (selected == 0 || pid != selected) {
                    return;
                }
                if kind == "Files" && last_pid != selected {
                    paths.clear();
                    last_pid = selected;
                }
                if kind == "Network"
                    && !(matches!(id, 12 | 15 | 28 | 31 | 42 | 43 | 58 | 59)
                        || (selected != 0 && matches!(id, 10 | 11 | 26 | 27)))
                {
                    return;
                }
                let Ok(schema) = schemas.event_schema(r) else {
                    return;
                };
                let p = Parser::create(r, &schema);
                let s = |key: &str| p.try_parse::<String>(key).unwrap_or_default();
                let num = |key: &str| p.try_parse::<u32>(key).ok();
                let mut detail = String::new();
                let mut status = None;
                let (op, target) = match kind {
                    "DNS" => {
                        detail = format!(
                            "DNS type: {:?}\nAnswers: {}",
                            num("QueryType"),
                            s("QueryResults")
                        );
                        status = num("QueryStatus");
                        ("DNS query", s("QueryName"))
                    }
                    "Network" => {
                        let Some(owner) = num("PID") else { return };
                        pid = owner;
                        if pid == std::process::id() {
                            return;
                        }
                        let tcp_data = matches!(id, 10 | 11 | 26 | 27);
                        if tcp_data && pid != selected {
                            return;
                        }
                        let endpoint = |name: &str, port: &str| -> Option<SocketAddr> {
                            let ip = p.try_parse::<IpAddr>(name).ok()?;
                            let port = p.try_parse::<u16>(port).ok()?;
                            Some(SocketAddr::new(ip, u16::from_be(port)))
                        };
                        let (Some(src), Some(dst)) =
                            (endpoint("saddr", "sport"), endpoint("daddr", "dport"))
                        else {
                            return;
                        };
                        if (tcp_data || id >= 42) && pid == selected && selected != 0 {
                            if let Some(size) = num("size") {
                                transfer(id, pid, src, dst, size, &mut FLOWS.lock().unwrap());
                            }
                            return;
                        }
                        let (op, remote) = match id {
                            12 | 28 => ("TCP connect", dst),
                            15 | 31 => ("TCP accept", src),
                            42 | 58 => ("UDP sent", dst),
                            _ => ("UDP received", src),
                        };
                        detail = format!(
                            "ETW event {id}\nSource: {src}\nDestination: {dst}\nSize: {} bytes",
                            num("size").unwrap_or_default()
                        );
                        (op, remote.to_string())
                    }
                    "Registry" => {
                        let op = match id {
                            1 => "Create key",
                            2 => "Open key",
                            3 => "Delete key",
                            4 => "Query key",
                            5 => "Set value",
                            6 => "Delete value",
                            7 => "Query value",
                            8 => "List keys",
                            _ => return,
                        };
                        let mut path = s("KeyName");
                        if path.is_empty() {
                            path = format!("{}\\{}", s("BaseName"), s("RelativeName"));
                        }
                        let name = s("ValueName");
                        if !name.is_empty() {
                            path.push('\\');
                            path.push_str(&name);
                        }
                        status = num("Status");
                        (op, path)
                    }
                    _ => {
                        let ptr = |name: &str| {
                            p.try_parse::<Pointer>(name).map(|v| *v).unwrap_or_default()
                        };
                        let key = ptr("FileKey");
                        let obj = ptr("FileObject");
                        let op = match id {
                            10 => "File name",
                            11 => {
                                paths.remove(&key);
                                return;
                            }
                            12 => "Open / create",
                            15 => "Read",
                            16 => "Write",
                            26 => "Delete",
                            27 => "Rename",
                            28 => "Link",
                            30 => "New file",
                            _ => return,
                        };
                        let mut path = s("FileName");
                        if path.is_empty() {
                            path = s("FilePath")
                        }
                        if paths.len() > 20000 {
                            paths.clear()
                        }
                        if !path.is_empty() {
                            for k in [key, obj] {
                                if k != 0 {
                                    paths.insert(k, path.clone());
                                }
                            }
                        } else {
                            path = paths
                                .get(&obj)
                                .or_else(|| paths.get(&key))
                                .cloned()
                                .unwrap_or_else(|| format!("Unresolved file 0x{obj:X}"));
                        }
                        if let Some(bytes) = num("IOSize") {
                            detail = format!("{bytes} bytes requested");
                        }
                        (op, path)
                    }
                };
                if pid == std::process::id() || target.is_empty() {
                    return;
                }
                let result = match status {
                    Some(0) => "Success".into(),
                    Some(n) => format!("0x{n:X}"),
                    None => "Observed".into(),
                };
                let mut e = Entry::new(kind, "", pid, op, target, &result);
                let stamp = r.raw_timestamp() / 10000 - 11644473600000;
                if (e.time - stamp).abs() < 86400000 {
                    e.time = stamp
                }
                e.detail = detail;
                if out.try_send(e).is_err() {
                    DROPPED.fetch_add(1, Relaxed);
                }
            })
            .build();
        trace = trace.enable(provider);
    }
    trace.start_and_process().map_err(|err| format!("{err:?}"))
}

#[test]
fn directions_share_the_same_flow() {
    let a = "127.0.0.1:1234".parse().unwrap();
    let b = "192.0.2.1:443".parse().unwrap();
    let mut data = Counters::new();
    transfer(10, 12, a, b, 100, &mut data);
    transfer(11, 12, b, a, 440, &mut data);
    transfer(10, 12, a, b, 23, &mut data);
    assert_eq!(data.len(), 1);
    assert_eq!(data.values().next(), Some(&[123, 440]));
    transfer(42, 12, a, b, 77, &mut data);
    transfer(43, 12, b, a, 22, &mut data);
    assert_eq!(data.len(), 2);
    assert!(data.values().any(|v| *v == [77, 22]));
}
