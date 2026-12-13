//! Portable file-descriptor observations. These show readable regular files
//! present in a process's descriptor table, never inferred read/write calls.
use crate::*;
use std::{
    collections::BTreeMap,
    io,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed},
    },
};

pub static SELECTED: AtomicU32 = AtomicU32::new(0);
pub static DROPPED: AtomicU64 = AtomicU64::new(0);
const MAX_FILES: usize = 16_384;

pub fn active_description() -> &'static str {
    "Selected-process open files sampled • no per-flow byte tracing"
}

pub struct TraceHandle {
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Drop for TraceHandle {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct File {
    path: PathBuf,
    // An inode/device change distinguishes replacement of an open descriptor
    // with a new file bearing the same name on Linux.
    identity: Option<(u64, u64)>,
}

#[derive(Debug)]
struct Snapshot {
    generation: String,
    app: String,
    files: BTreeMap<u32, File>,
}

#[cfg(target_os = "linux")]
fn generation(pid: u32) -> io::Result<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // comm can contain spaces and closing parentheses; starttime is field 22.
    let tail = stat
        .rsplit_once(')')
        .map(|(_, rest)| rest)
        .ok_or_else(|| io::Error::other("Invalid process stat"))?;
    tail.split_whitespace()
        .nth(19)
        .and_then(|value| value.parse::<u64>().ok())
        .map(|value| value.to_string())
        .ok_or_else(|| io::Error::other("Missing process start time"))
}

#[cfg(target_os = "linux")]
fn snapshot(pid: u32) -> io::Result<Snapshot> {
    use std::os::unix::fs::MetadataExt;
    let before = generation(pid)?;
    let app = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| format!("PID {pid}"));
    let mut files = BTreeMap::new();
    let entries = std::fs::read_dir(format!("/proc/{pid}/fd"))?;
    for (count, entry) in entries.enumerate() {
        if count >= MAX_FILES {
            return Err(io::Error::other(
                "Descriptor limit exceeded (16,384); snapshot was discarded",
            ));
        }
        let entry = entry?;
        let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        // A process may close a descriptor while it is being enumerated.
        let target = match std::fs::read_link(entry.path()) {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let metadata = match std::fs::metadata(entry.path()) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if metadata.is_file() {
            files.insert(
                fd,
                File {
                    path: target,
                    identity: Some((metadata.dev(), metadata.ino())),
                },
            );
        }
    }
    if generation(pid)? != before {
        return Err(io::Error::other("Process identity changed during sampling"));
    }
    Ok(Snapshot {
        generation: before,
        app,
        files,
    })
}

#[cfg(target_os = "macos")]
fn generation(pid: u32) -> io::Result<String> {
    let mut command = std::process::Command::new("/bin/ps");
    command
        .args(["-p", &pid.to_string(), "-o", "lstart="])
        .env("LC_ALL", "C");
    let output = crate::command::output(&mut command, Duration::from_secs(2), 4096)?;
    let start = String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if !output.status.success() || start.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Process exited or its start time is unavailable",
        ));
    }
    Ok(start)
}

// lsof -F0 ends fields with NUL and sets with LF. Split fields only on NUL;
// filenames containing line breaks must not become additional records.
// https://github.com/lsof-org/lsof/blob/master/docs/manpage.md
#[cfg(any(target_os = "macos", test))]
fn parse_lsof(data: &[u8], expected_pid: u32) -> io::Result<BTreeMap<u32, File>> {
    let mut files = BTreeMap::new();
    let mut pid = None;
    let mut matched = false;
    let mut fd = None;
    let mut regular = false;
    let mut name: Option<PathBuf> = None;
    let flush = |files: &mut BTreeMap<u32, File>,
                 pid: Option<u32>,
                 fd: Option<u32>,
                 regular: bool,
                 name: &Option<PathBuf>| {
        if pid == Some(expected_pid)
            && regular
            && let (Some(fd), Some(path)) = (fd, name)
        {
            files.insert(
                fd,
                File {
                    path: path.clone(),
                    identity: None,
                },
            );
        }
    };
    for field in data.split(|b| *b == 0) {
        let field = field.strip_prefix(b"\n").unwrap_or(field);
        let Some((&tag, value)) = field.split_first() else {
            continue;
        };
        let value = String::from_utf8_lossy(value);
        match tag {
            b'p' => {
                flush(&mut files, pid, fd, regular, &name);
                pid = value.parse().ok();
                matched |= pid == Some(expected_pid);
                fd = None;
                regular = false;
                name = None;
            }
            b'f' => {
                flush(&mut files, pid, fd, regular, &name);
                fd = value.parse::<u32>().ok();
                regular = false;
                name = None;
            }
            b't' => regular = value == "REG",
            b'n' => name = Some(PathBuf::from(value.as_ref())),
            _ => {}
        }
        if files.len() > MAX_FILES {
            return Err(io::Error::other("Too many open files; snapshot discarded"));
        }
    }
    flush(&mut files, pid, fd, regular, &name);
    if !matched {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "No readable descriptor data; the process may have exited or access may be restricted",
        ));
    }
    if files.len() > MAX_FILES {
        return Err(io::Error::other("Too many open files; snapshot discarded"));
    }
    Ok(files)
}

#[cfg(any(target_os = "macos", test))]
fn lsof_name(data: &[u8], expected_pid: u32) -> String {
    let mut pid = None;
    for field in data.split(|byte| *byte == 0) {
        let field = field.strip_prefix(b"\n").unwrap_or(field);
        let Some((&tag, value)) = field.split_first() else {
            continue;
        };
        match tag {
            b'p' => {
                pid = std::str::from_utf8(value)
                    .ok()
                    .and_then(|text| text.parse::<u32>().ok())
            }
            b'c' if pid == Some(expected_pid) && !value.is_empty() => {
                return String::from_utf8_lossy(value).into_owned();
            }
            _ => {}
        }
    }
    format!("PID {expected_pid}")
}

#[cfg(target_os = "macos")]
fn snapshot(pid: u32) -> io::Result<Snapshot> {
    let before = generation(pid)?;
    let mut command = std::process::Command::new("/usr/sbin/lsof");
    command
        .args(["-nP", "-a", "-p", &pid.to_string(), "-F0pcftn"])
        .env("LC_ALL", "C");
    let output = crate::command::output(&mut command, Duration::from_secs(3), 4 * 1024 * 1024)?;
    if !output.status.success() {
        let reason: String = String::from_utf8_lossy(&output.stderr)
            .trim()
            .chars()
            .take(240)
            .collect();
        return Err(io::Error::other(if reason.is_empty() {
            "lsof could not inspect the process (exited or permission restricted)".into()
        } else {
            reason
        }));
    }
    // Warnings about missing inspection permissions mean a partial snapshot.
    // Discard it rather than inventing file-close events.
    if !output.stderr.is_empty() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr)
                .trim()
                .chars()
                .take(240)
                .collect::<String>(),
        ));
    }
    let files = parse_lsof(&output.stdout, pid)?;
    let app = lsof_name(&output.stdout, pid);
    if generation(pid)? != before {
        return Err(io::Error::other("Process identity changed during sampling"));
    }
    Ok(Snapshot {
        generation: before,
        app,
        files,
    })
}

fn changes(pid: u32, previous: Option<&Snapshot>, current: &Snapshot) -> Vec<Entry> {
    let previous = previous.filter(|old| old.generation == current.generation);
    let mut entries = Vec::new();
    let mut add = |fd: u32, file: &File, app: &str, operation: &str| {
        let mut entry = Entry::new(
            "Files",
            app,
            pid,
            operation,
            file.path.to_string_lossy().into(),
            "Sampled",
        );
        entry.detail = format!(
            "File descriptor: {fd}\nProcess start marker: {}\n\nThe regular file was {} in the readable descriptor table. This is a periodic observation, not an open/close syscall or proof of a read/write. Brief activity between samples, permission-restricted descriptors and memory-mapped files without open descriptors can be missed.",
            current.generation,
            if operation == "File no longer observed" {
                "no longer present"
            } else {
                "present"
            },
        );
        entries.push(entry);
    };
    if let Some(old) = previous {
        for (&fd, file) in &old.files {
            if current.files.get(&fd) != Some(file) {
                add(fd, file, &old.app, "File no longer observed");
            }
        }
    }
    for (&fd, file) in &current.files {
        if previous.and_then(|old| old.files.get(&fd)) != Some(file) {
            add(
                fd,
                file,
                &current.app,
                if previous.is_none() {
                    "Open file observed"
                } else {
                    "New open file observed"
                },
            );
        }
    }
    entries
}

pub(crate) fn send(tx: &mpsc::SyncSender<Entry>, entry: Entry) -> bool {
    match tx.try_send(entry) {
        Ok(()) => true,
        Err(mpsc::TrySendError::Full(_)) => {
            DROPPED.fetch_add(1, Relaxed);
            true
        }
        Err(mpsc::TrySendError::Disconnected(_)) => false,
    }
}

pub fn start(tx: mpsc::SyncSender<Entry>) -> Result<TraceHandle, String> {
    #[cfg(target_os = "macos")]
    if !std::path::Path::new("/usr/sbin/lsof").is_file() {
        return Err("lsof is unavailable; selected-process file observations cannot start".into());
    }
    let stop = Arc::new(AtomicBool::new(false));
    let halt = stop.clone();
    let worker = thread::Builder::new().name("waymark-files".into()).spawn(move || {
        let mut selected = 0;
        let mut previous: Option<Snapshot> = None;
        let mut warning = String::new();
        while !halt.load(Relaxed) {
            let pid = SELECTED.load(Relaxed);
            if selected != pid {
                previous = None;
                warning.clear();
                selected = pid;
            }
            if pid != 0 {
                match snapshot(pid) {
                    Ok(current) => {
                        if SELECTED.load(Relaxed) != pid { continue; }
                        for entry in changes(pid, previous.as_ref(), &current) {
                            if !send(&tx, entry) { return; }
                        }
                        previous = Some(current);
                        warning.clear();
                    }
                    Err(error) => {
                        let reason = error.to_string();
                        if warning != reason {
                            let mut entry = Entry::new("Files", &format!("PID {pid}"), pid, "File observation unavailable", format!("PID {pid}"), "Unavailable");
                            entry.detail = format!("{reason}\n\nNo file closures were inferred from this failed or incomplete sample. The next successful sample starts a new baseline.");
                            if !send(&tx, entry) { return; }
                            warning = reason;
                        }
                        previous = None;
                    }
                }
            }
            // Interruptible wait bounds shutdown delay without busy-spinning.
            for _ in 0..10 {
                if halt.load(Relaxed) { return; }
                thread::sleep(Duration::from_millis(100));
            }
        }
    }).map_err(|error| error.to_string())?;
    Ok(TraceHandle {
        stop,
        worker: Some(worker),
    })
}

// Per-flow byte counts are not fabricated from socket presence. Windows ETW
// provides those events through this same interface.
pub fn drain() -> Vec<Entry> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot_with(generation: &str, fd: u32, path: &str) -> Snapshot {
        Snapshot {
            generation: generation.into(),
            app: "captured process".into(),
            files: [(
                fd,
                File {
                    path: path.into(),
                    identity: None,
                },
            )]
            .into(),
        }
    }

    #[test]
    fn descriptor_replacement_is_observed_without_claiming_io() {
        let mut before = snapshot_with("11", 3, "/tmp/a");
        before.app = "before exec".into();
        let mut after = snapshot_with("11", 3, "/tmp/b");
        after.app = "after exec".into();
        let entries = changes(42, Some(&before), &after);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].op, "File no longer observed");
        assert_eq!(entries[1].op, "New open file observed");
        assert_eq!(entries[0].app, "before exec");
        assert_eq!(entries[1].app, "after exec");
        assert!(
            entries
                .iter()
                .all(|e| e.result == "Sampled" && e.detail.contains("not an open/close syscall"))
        );
        assert!(changes(42, Some(&before), &before).is_empty());
    }

    #[test]
    fn reused_pid_starts_a_new_baseline() {
        let before = snapshot_with("11", 3, "/tmp/old");
        let after = snapshot_with("12", 4, "/tmp/new");
        let entries = changes(42, Some(&before), &after);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].op, "Open file observed");
    }

    #[test]
    fn lsof_only_includes_numeric_regular_descriptors_of_selected_pid() {
        let data = b"p42\0cProgram With Spaces\0\nf3\0tREG\0n/tmp/with\nnewline\0\nf4\0tIPv4\0n127.0.0.1:443\0\nfcwd\0tDIR\0n/tmp\0\nftxt\0tREG\0n/usr/bin/app\0\np99\0cOther\0\nf7\0tREG\0n/tmp/other\0\n";
        let files = parse_lsof(data, 42).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[&3].path, PathBuf::from("/tmp/with\nnewline"));
        assert_eq!(lsof_name(data, 42), "Program With Spaces");
        assert_eq!(lsof_name(data, 99), "Other");
        assert!(parse_lsof(data, 100).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn own_regular_file_is_visible_in_live_procfs() {
        use std::os::fd::AsRawFd;
        let path = std::env::temp_dir().join(format!(
            "waymark-descriptor-{}-{}",
            std::process::id(),
            Local::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let file = std::fs::File::create_new(&path).unwrap();
        let current = snapshot(std::process::id()).unwrap();
        assert_eq!(current.files[&(file.as_raw_fd() as u32)].path, path);
        drop(file);
        std::fs::remove_file(path).unwrap();
    }
}
