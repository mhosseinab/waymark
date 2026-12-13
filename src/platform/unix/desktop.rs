//! Desktop integration shared by the macOS and Linux collectors.
//!
//! Notifications are optional. A failed desktop notification never stops capture.

use crate::*;
use std::{
    io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// Keeps the UI's notification interface uniform without installing a tray service.
pub struct Tray;

impl Tray {
    pub fn new(_cc: &eframe::CreationContext) -> Self {
        Self
    }

    pub fn window(&self) -> isize {
        0
    }

    pub fn alert(&mut self, title: &str, body: &str) -> bool {
        Self::notify(0, title, body)
    }

    pub fn notify(_window: isize, title: &str, body: &str) -> bool {
        let title: String = title.chars().take(200).collect();
        let body: String = body.chars().take(2000).collect();
        #[cfg(target_os = "linux")]
        let mut command = {
            let mut command = Command::new("notify-send");
            command.args(["--app-name=Waymark", "--", &title, &body]);
            command
        };
        #[cfg(target_os = "macos")]
        let mut command = {
            // Message text is passed as arguments, never inserted into AppleScript.
            let mut command = Command::new("/usr/bin/osascript");
            command.args([
                "-e",
                "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run",
                "--",
                &title,
                &body,
            ]);
            command
        };
        crate::command::output(&mut command, Duration::from_secs(3), 16 * 1024)
            .is_ok_and(|output| output.status.success())
    }
}

/// Process initials are shown when no platform-independent application icon exists.
pub fn icon(_pid: u32) -> Option<ColorImage> {
    None
}

pub fn choose_log(window: isize, directory: &Path) -> Option<PathBuf> {
    choose_file(window, directory, "Waymark logs (*.jsonl)\0*.jsonl\0\0")
}

fn file_filters(filter: &str) -> Vec<(&str, Vec<&str>)> {
    let mut fields = filter.split('\0');
    let mut filters = Vec::new();
    while let (Some(label), Some(pattern)) = (fields.next(), fields.next()) {
        if label.is_empty() {
            break;
        }
        let extensions: Vec<_> = pattern
            .split(';')
            .filter_map(|value| value.trim().strip_prefix("*."))
            .filter(|extension| !extension.is_empty() && *extension != "*")
            .collect();
        if !extensions.is_empty() {
            filters.push((label, extensions));
        }
    }
    filters
}

pub fn choose_file(_window: isize, directory: &Path, filter: &str) -> Option<PathBuf> {
    let mut dialog = rfd::FileDialog::new().set_title("Open in Waymark");
    if directory.is_absolute() && directory.is_dir() {
        dialog = dialog.set_directory(directory);
    }
    for (label, extensions) in file_filters(filter) {
        dialog = dialog.add_filter(label, &extensions);
    }
    dialog.pick_file()
}

pub fn open_folder(directory: &Path) -> io::Result<()> {
    std::fs::create_dir_all(directory)?;
    // An absolute path also prevents paths from being interpreted as command options.
    let directory = directory.canonicalize()?;
    #[cfg(target_os = "linux")]
    let mut command = Command::new("xdg-open");
    #[cfg(target_os = "macos")]
    let mut command = Command::new("/usr/bin/open");
    // This is a desktop launch, not a capture command: do not kill its process
    // group when the launcher exits, since the file manager may be in that group.
    let mut child = command
        .arg(&directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(child.wait());
    });
    // Surface immediate launcher failures, while allowing desktop applications
    // which keep their launcher alive to run for as long as needed.
    match receiver.recv_timeout(Duration::from_millis(100)) {
        Ok(Ok(status)) if !status.success() => Err(io::Error::other(format!(
            "The desktop could not open {} ({status})",
            directory.display()
        ))),
        Ok(Err(error)) => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_native_file_filters_without_losing_extensions() {
        assert_eq!(
            file_filters("HTTP archive (*.har, *.json)\0*.har;*.json\0Logs\0*.jsonl;*.ndjson\0\0"),
            vec![
                ("HTTP archive (*.har, *.json)", vec!["har", "json"]),
                ("Logs", vec!["jsonl", "ndjson"]),
            ]
        );
        assert!(file_filters("All files\0*.*\0\0").is_empty());
        assert!(file_filters("Incomplete filter").is_empty());
    }
}
