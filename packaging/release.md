# Waymark 0.2.0

Rust desktop activity monitor for Windows, macOS and Linux, adapted from Trace.
See README.md for source capabilities and build instructions. See NOTICE.md for
upstream attribution and the unresolved upstream license status; this port does
not assign a new license to the original code.

## Windows x64 packages

- **Waymark.exe** is the portable application.
- **Waymark.msi** installs in `C:\Program Files\Waymark` and adds an all-users Start menu shortcut. The installer requests administrator access for installation. It has its own upgrade identity and can coexist with Trace.
- **SHA256SUMS.txt** contains checksums for the executable, installer and included documents.

The application starts with the current user's permissions. Use **Open as
administrator** in **Find owner** to request a separate elevated window for
sources that need it. Firewall
availability depends on event-channel permissions. The application does not
change firewall rules or audit settings.

## Shared tools

**Find owner** looks up TCP listeners, UDP sockets, or processes using a file.
Use **View activity** to filter the Event Log to a process. Administrator
visibility still follows OS and session restrictions.

Inspect processes and observed TCP connections, filter or pause the event view,
export and replay JSONL events, import HAR files, and follow application-supplied
HTTP JSONL logs. HTTP bodies come from those files; network observations do not
decrypt HTTPS. Linux and macOS use polling and report available source permissions.
Open-file observations on those systems do not capture reads or writes.

## Packaging validation

Run `./packaging/build.ps1`, `./packaging/verify.ps1`, and the guarded
`./packaging/test-install.ps1` on a disposable Windows GitHub-hosted runner.
The last command installs and removes the MSI. For an existing release build,
pass `-SkipBuild -BinaryPath target/x86_64-pc-windows-msvc/release/waymark.exe`
to the build script. These commands require PowerShell 7.3+, the .NET 8 SDK,
the Rust MSVC toolchain and the Windows SDK manifest utility.

The scripts build unsigned packages. Successful compilation on one platform
does not validate desktop integration or installer behavior on another platform.
