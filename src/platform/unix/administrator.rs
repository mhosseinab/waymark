use crate::command;
use std::{
    ffi::OsString,
    process::{Command, Stdio},
    time::Duration,
};

pub(crate) const LAUNCH_ARG: &str = "--launch-admin-window";

pub(crate) fn elevated() -> bool {
    // The kernel determines process credentials.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(target_os = "linux")]
pub(crate) fn request(_window: isize) -> Result<(), String> {
    use std::{os::unix::fs::FileTypeExt, path::PathBuf};

    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let mut launch = Command::new("/usr/bin/pkexec");
    launch
        .arg("--disable-internal-agent")
        .arg(exe)
        .arg(LAUNCH_ARG);
    let wayland = std::env::var_os("WAYLAND_DISPLAY")
        .map(PathBuf::from)
        .and_then(|path| {
            if path.is_absolute() {
                Some(path)
            } else {
                Some(PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?).join(path))
            }
        })
        .filter(|path| {
            path.metadata()
                .is_ok_and(|meta| meta.file_type().is_socket())
        });
    if let Some(socket) = wayland {
        launch.arg("wayland").arg(socket);
    } else {
        let display = std::env::var("DISPLAY")
            .ok()
            .filter(|display| local_x_display(display))
            .ok_or(
                "Waymark needs a local Wayland or X11 desktop to open an administrator window.",
            )?;
        let authority = std::env::var_os("XAUTHORITY")
            .map(PathBuf::from)
            .or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join(".Xauthority")));
        launch.arg("x11").arg(display);
        if let Some(authority) = authority.filter(|path| path.is_absolute() && path.is_file()) {
            launch.arg(authority);
        }
    }
    authorize(&mut launch)
}

#[cfg(target_os = "macos")]
pub(crate) fn request(_window: isize) -> Result<(), String> {
    use std::path::Path;

    const INSTALLED_EXECUTABLE: &str = "/Applications/Waymark.app/Contents/MacOS/waymark";
    let exe = std::env::current_exe()
        .and_then(|path| path.canonicalize())
        .map_err(|error| error.to_string())?;
    let installed = Path::new(INSTALLED_EXECUTABLE).canonicalize().map_err(
        |_| "Install Waymark.app in /Applications before opening an administrator window.",
    )?;
    if exe != installed {
        return Err(
            "Open /Applications/Waymark.app before requesting an administrator window.".into(),
        );
    }
    // The installed path and arguments are fixed. No user paths or text are passed to the shell.
    authorize(Command::new("/usr/bin/osascript").args([
        "-e",
        "do shell script \"/Applications/Waymark.app/Contents/MacOS/waymark --launch-admin-window\" with administrator privileges",
    ]))
}

fn authorize(command: &mut Command) -> Result<(), String> {
    let output =
        command::output(command, Duration::from_secs(120), 16 * 1024).map_err(|error| {
            if cfg!(target_os = "linux") && error.kind() == std::io::ErrorKind::NotFound {
                "PolicyKit’s pkexec is unavailable on this system.".into()
            } else {
                format!("Could not open an administrator window: {error}")
            }
        })?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.code() == Some(126) || stderr.contains("(-128)") {
        return Err("Administrator authorization was canceled.".into());
    }
    let detail = stderr
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or_default();
    Err(format!(
        "Administrator launch failed ({}) {detail}",
        output.status
    ))
}

#[cfg(target_os = "linux")]
fn local_x_display(display: &str) -> bool {
    display.strip_prefix(':').is_some_and(|number| {
        let (display, screen) = number.split_once('.').unwrap_or((number, "0"));
        [display, screen]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

pub(crate) fn launch(args: &[OsString]) -> Result<(), String> {
    use std::os::unix::process::CommandExt;

    if !elevated() {
        return Err("The administrator launcher requires OS authorization.".into());
    }
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let mut child = Command::new(exe);
    #[cfg(target_os = "linux")]
    match args {
        [kind, socket] if kind == "wayland" && std::path::Path::new(socket).is_absolute() => {
            child.env("WAYLAND_DISPLAY", socket);
        }
        [kind, display, rest @ ..]
            if kind == "x11"
                && display.to_str().is_some_and(local_x_display)
                && rest.len() <= 1 =>
        {
            child.env("DISPLAY", display);
            if let Some(authority) = rest
                .first()
                .filter(|path| std::path::Path::new(path).is_absolute())
            {
                child.env("XAUTHORITY", authority);
            }
        }
        _ => return Err("Invalid local display arguments for administrator launch.".into()),
    }
    #[cfg(target_os = "macos")]
    if !args.is_empty() {
        return Err("Unexpected arguments for administrator launch.".into());
    }
    let mut process = child
        .arg("--find-owner")
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("Could not start Waymark: {error}"))?;
    // A disconnected display may fail immediately. Leave a started window independent
    // of the launcher so the original capture can stay open.
    std::thread::sleep(Duration::from_millis(450));
    if let Some(status) = process.try_wait().map_err(|error| error.to_string())? {
        return Err(format!(
            "The administrator window could not open ({status})."
        ));
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn administrator_launcher_accepts_only_local_x_display_names() {
        assert!(local_x_display(":0"));
        assert!(local_x_display(":12.0"));
        for value in ["", ":", "localhost:1", ":1.", ":2.1.0", ":-1"] {
            assert!(!local_x_display(value));
        }
    }
}
