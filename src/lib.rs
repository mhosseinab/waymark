use chrono::Local;
use eframe::egui::{self, *};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::mpsc::{self, Receiver, SyncSender as Sender},
    thread,
    time::Duration,
};
#[cfg(unix)]
mod command;
#[cfg(target_os = "linux")]
#[path = "platform/unix/dns.rs"]
mod dns;
#[cfg(target_os = "windows")]
#[path = "platform/windows/firewall.rs"]
mod firewall;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "platform/unix/firewall.rs"]
mod firewall;
#[cfg(target_os = "windows")]
#[path = "platform/windows/native.rs"]
mod native;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "platform/unix/native.rs"]
mod native;
mod ownership;
mod requests;
#[cfg(target_os = "windows")]
#[path = "platform/windows/tracing.rs"]
mod tracing;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "platform/unix/tracing.rs"]
mod tracing;
mod ui;
#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
compile_error!("Waymark supports Windows, macOS, and Linux.");
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Entry {
    time: i64,
    kind: String,
    app: String,
    pid: u32,
    op: String,
    target: String,
    result: String,
    detail: String,
    #[serde(skip)]
    alert: bool,
}
impl Entry {
    fn new(kind: &str, app: &str, pid: u32, op: &str, target: String, result: &str) -> Self {
        Self {
            time: Local::now().timestamp_millis(),
            kind: kind.into(),
            app: app.into(),
            pid,
            op: op.into(),
            target,
            result: result.into(),
            detail: String::new(),
            alert: false,
        }
    }
    fn stamp(&self, full: bool) -> String {
        chrono::DateTime::from_timestamp_millis(self.time)
            .unwrap_or_default()
            .with_timezone(&Local)
            .format(if full {
                "%Y-%m-%d %H:%M:%S%.3f %:z"
            } else {
                "%H:%M:%S%.3f"
            })
            .to_string()
    }
}
type Processes = HashMap<u32, (String, u32)>;
enum Msg {
    Warning(String),
    Event(Entry),
    Status(usize, String),
    Snapshot(Processes),
}
pub fn run() -> eframe::Result {
    run_window(false)
}

fn run_window(find_owner: bool) -> eframe::Result {
    let title = if native::elevated() {
        "Waymark • Administrator"
    } else {
        "Waymark • Activity monitor"
    };
    let mut viewport = ViewportBuilder::default()
        .with_app_id("io.waymark.monitor")
        .with_inner_size([1440., 884.])
        .with_min_inner_size([1020., 660.]);
    if let Some(icon) = ui::app_icon() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        title,
        options,
        Box::new(move |cc| Ok(Box::new(ui::Desk::new(cc, find_owner)))),
    )
}

pub fn platform_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Linux"
    }
}

/// A headless diagnostic path also used by the native CI jobs.
pub fn main_entry(args: impl IntoIterator<Item = std::ffi::OsString>) -> Result<(), String> {
    let args: Vec<_> = args.into_iter().collect();
    match args.as_slice() {
        [] => run().map_err(|error| error.to_string()),
        [arg] if arg == "--find-owner" => run_window(true).map_err(|error| error.to_string()),
        #[cfg(unix)]
        [arg, rest @ ..] if arg == native::administrator::LAUNCH_ARG => {
            native::administrator::launch(rest)
        }
        [arg] if arg == "--version" || arg == "-V" => {
            println!(
                "Waymark {} ({})",
                env!("CARGO_PKG_VERSION"),
                platform_name()
            );
            Ok(())
        }
        [arg] if arg == "--help" || arg == "-h" => {
            println!(
                "Waymark — local activity monitor\n\nUsage: waymark [--help | --version | --snapshot | --find-owner]\n\nWith no arguments, opens the desktop monitor.\n--find-owner opens the port and file lookup.\n--snapshot prints a JSON process/TCP snapshot without opening a window.\nSampling can miss short-lived activity. Visibility follows OS permissions."
            );
            Ok(())
        }
        [arg] if arg == "--snapshot" => {
            let (processes, connections) = native::snapshot()?;
            let snapshot = serde_json::json!({
                "application": "Waymark",
                "version": env!("CARGO_PKG_VERSION"),
                "platform": platform_name(),
                "captured_at": Local::now().to_rfc3339(),
                "processes": processes,
                "connections": connections,
                "notes": "Snapshot only; access depends on OS permissions. Connections do not identify HTTP bodies or traffic volume."
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&snapshot).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        _ => Err("Unknown arguments. Run waymark --help for usage.".into()),
    }
}
