//! Read-only systemd-resolved query results from the local Varlink monitor.
use crate::{Entry, tracing};
use serde::Deserialize;
use std::{
    io::{self, BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc::SyncSender,
    },
    thread,
    time::{Duration, Instant},
};

const SOCKET: &str = "/run/systemd/resolve/io.systemd.Resolve.Monitor";
const MAX_REPLY: usize = 1024 * 1024;
const POLL: Duration = Duration::from_millis(250);

#[derive(Deserialize)]
struct Reply {
    error: Option<String>,
    parameters: Option<Query>,
}

#[derive(Deserialize)]
struct Query {
    ready: Option<bool>,
    state: Option<String>,
    rcode: Option<i32>,
    question: Option<Vec<Question>>,
}

#[derive(Deserialize)]
struct Question {
    name: String,
    #[serde(rename = "type")]
    record_type: u16,
}

impl Query {
    fn entries(self) -> impl Iterator<Item = Entry> {
        let state = self.state.unwrap_or_else(|| "Observed".into());
        self.question.into_iter().flatten().filter(|question| {
            !question.name.is_empty() && question.name.len() <= 1024
        }).map(move |question| {
            let mut entry = Entry::new(
                "DNS", "systemd-resolved", 0, "Resolver query",
                question.name, &state,
            );
            entry.detail = format!(
                "Source: systemd-resolved local resolver\nDNS record type: {}\n{}\nThe resolver does not report the requesting PID. Results may come from cache. Lookups that bypass this resolver are outside this source.",
                question.record_type,
                self.rcode.map(|code| format!("DNS response code: {code}\n")).unwrap_or_default(),
            );
            entry
        })
    }
}

pub struct Monitor {
    stop: Arc<AtomicBool>,
    authorize: Arc<AtomicBool>,
    status: Arc<Mutex<Status>>,
    worker: Option<thread::JoinHandle<()>>,
}

#[derive(Clone)]
pub enum Status {
    Connecting,
    AuthorizationRequired(String),
    Authorizing,
    Active,
    Unavailable(String),
}

impl Monitor {
    pub fn start(tx: SyncSender<Entry>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let authorize = Arc::new(AtomicBool::new(false));
        let status = Arc::new(Mutex::new(Status::Connecting));
        let halt = stop.clone();
        let request = authorize.clone();
        let current = status.clone();
        let worker = thread::Builder::new()
            .name("waymark-dns".into())
            .spawn(move || {
                while !halt.load(Relaxed) {
                    let interactive = request.swap(false, Relaxed);
                    let result = UnixStream::connect(SOCKET)
                        .map_err(|error| {
                            io::Error::other(format!("systemd-resolved monitor: {error}"))
                        })
                        .and_then(|socket| listen(socket, interactive, &halt, &current, &tx));
                    let Err(error) = result else { return };
                    let needs_authorization = {
                        let mut status = current.lock().unwrap();
                        let needs_authorization = error.kind() == io::ErrorKind::PermissionDenied
                            || matches!(*status, Status::Authorizing);
                        *status = if needs_authorization {
                            Status::AuthorizationRequired(error.to_string())
                        } else {
                            Status::Unavailable(error.to_string())
                        };
                        needs_authorization
                    };
                    if needs_authorization {
                        while !halt.load(Relaxed) && !request.load(Relaxed) {
                            thread::park();
                        }
                    } else {
                        for _ in 0..20 {
                            if halt.load(Relaxed) {
                                return;
                            }
                            thread::park_timeout(POLL);
                        }
                    }
                }
            });
        if let Err(error) = &worker {
            *status.lock().unwrap() = Status::Unavailable(error.to_string());
        }
        Self {
            stop,
            authorize,
            status,
            worker: worker.ok(),
        }
    }

    pub fn status(&self) -> Status {
        self.status.lock().unwrap().clone()
    }

    pub fn authorize(&self) {
        let mut status = self.status.lock().unwrap();
        if matches!(*status, Status::AuthorizationRequired(_))
            && let Some(worker) = &self.worker
        {
            *status = Status::Authorizing;
            self.authorize.store(true, Relaxed);
            worker.thread().unpark();
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

fn listen(
    mut socket: UnixStream,
    interactive: bool,
    stop: &AtomicBool,
    status: &Mutex<Status>,
    tx: &SyncSender<Entry>,
) -> io::Result<()> {
    socket.set_read_timeout(Some(POLL))?;
    socket.set_write_timeout(Some(POLL))?;
    write!(
        socket,
        "{{\"method\":\"io.systemd.Resolve.Monitor.SubscribeQueryResults\",\"parameters\":{{\"allowInteractiveAuthentication\":{interactive}}},\"more\":true}}\0"
    )?;
    let mut reader = BufReader::new(socket);
    let mut frame = Vec::new();
    let started = Instant::now();
    let handshake_timeout = Duration::from_secs(if interactive { 90 } else { 3 });
    let mut ready = false;
    while !stop.load(Relaxed) {
        if !ready && started.elapsed() > handshake_timeout {
            return Err(io::Error::other(if interactive {
                "Authorization timed out. Use Authorize DNS monitoring to try again."
            } else {
                "systemd-resolved did not confirm the subscription"
            }));
        }
        let chunk = match reader.fill_buf() {
            Ok([]) => {
                return Err(io::Error::other(
                    "systemd-resolved closed its monitor socket",
                ));
            }
            Ok(chunk) => chunk,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        let end = chunk.iter().position(|&byte| byte == 0);
        let length = end.unwrap_or(chunk.len());
        if frame.len() + length > MAX_REPLY {
            return Err(io::Error::other("systemd-resolved reply exceeds 1 MiB"));
        }
        frame.extend_from_slice(&chunk[..length]);
        reader.consume(length + usize::from(end.is_some()));
        if end.is_none() {
            continue;
        }
        let reply: Reply = serde_json::from_slice(&frame)?;
        frame.clear();
        if let Some(error) = reply.error {
            if error == "io.systemd.InteractiveAuthenticationRequired" {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "systemd-resolved requires authorization to monitor queries",
                ));
            }
            if interactive
                && !ready
                && matches!(
                    error.as_str(),
                    "org.varlink.service.PermissionDenied" | "io.systemd.PermissionDenied"
                )
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "The desktop did not authorize DNS monitoring.",
                ));
            }
            return Err(io::Error::other(format!("systemd-resolved: {error}")));
        }
        let query = reply
            .parameters
            .ok_or_else(|| io::Error::other("systemd-resolved returned no monitor data"))?;
        if query.ready == Some(true) {
            ready = true;
            *status.lock().unwrap() = Status::Active;
        } else if ready {
            for entry in query.entries() {
                if !tracing::send(tx, entry) {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_can_require_authorization_and_deliver_events_after_approval() {
        let fixtures: [(bool, &[u8]); 2] = [
            (
                false,
                b"{\"error\":\"io.systemd.InteractiveAuthenticationRequired\"}\0",
            ),
            (
                true,
                b"{\"continues\":true,\"parameters\":{\"ready\":true}}\0{\"continues\":true,\"parameters\":{\"state\":\"success\",\"question\":[{\"name\":\"example.org\",\"type\":28}]}}\0",
            ),
        ];
        for (interactive, replies) in fixtures {
            let (client, mut server) = UnixStream::pair().unwrap();
            server.set_read_timeout(Some(POLL)).unwrap();
            server.write_all(replies).unwrap();
            server.shutdown(std::net::Shutdown::Write).unwrap();
            let (tx, rx) = std::sync::mpsc::sync_channel(2);
            let status = Mutex::new(Status::Connecting);
            let result = listen(client, interactive, &AtomicBool::new(false), &status, &tx);
            let mut request = Vec::new();
            BufReader::new(server).read_until(0, &mut request).unwrap();
            assert_eq!(request.pop(), Some(0));
            let request: serde_json::Value = serde_json::from_slice(&request).unwrap();
            assert_eq!(
                request["parameters"]["allowInteractiveAuthentication"],
                interactive
            );
            assert_eq!(request["more"], true);
            if interactive {
                assert!(matches!(*status.lock().unwrap(), Status::Active));
                let event = rx.try_recv().unwrap();
                assert_eq!(
                    (event.kind.as_str(), event.target.as_str()),
                    ("DNS", "example.org")
                );
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
                assert!(rx.try_recv().is_err());
            }
        }
    }

    #[test]
    fn resolver_results_keep_query_types_and_leave_pid_unknown() {
        let reply: Reply = serde_json::from_str(
            r#"{"continues":true,"parameters":{"state":"success","question":[{"name":"example.org","class":1,"type":1},{"name":"example.org","class":1,"type":28}]}}"#,
        ).unwrap();
        let entries = reply.parameters.unwrap().entries().collect::<Vec<_>>();
        assert_eq!(entries.len(), 2);
        assert!(
            entries
                .iter()
                .all(|e| e.kind == "DNS" && e.target == "example.org" && e.pid == 0)
        );
        assert!(entries[1].detail.contains("record type: 28"));
    }
}
