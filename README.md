# Waymark

A local desktop activity monitor for **Windows, macOS, and Linux**, written in Rust with egui/eframe.

[Project website and screenshots](https://mhosseinab.github.io/waymark/)

## What it captures

| Feature                               | Windows                                    | Linux                                                                   | macOS                                                   |
| ------------------------------------- | ------------------------------------------ | ----------------------------------------------------------------------- | ------------------------------------------------------- |
| Processes and parent relationships    | Toolhelp snapshots                         | /proc snapshots                                                         | ps snapshots                                            |
| Established IPv4/IPv6 TCP connections | Windows TCP tables                         | /proc TCP tables + socket-inode owners                                  | lsof machine output                                     |
| Selected-process files                | ETW file operations                        | Observed regular file descriptors                                       | Observed regular file descriptors                       |
| DNS events                            | ETW, if accessible                         | systemd-resolved lookups, if its local monitor is accessible            | Not available                                           |
| Registry operations                   | ETW, if accessible                         | Not applicable                                                          | Not applicable                                          |
| Per-flow transfer sizes / UDP events  | ETW, if accessible                         | Not available                                                           | Not available                                           |
| Firewall changes                      | Windows Firewall operational event channel | nftables or iptables snapshots, with a saved UFW configuration fallback | PF filter rules/status + application firewall snapshots |
| HAR / HTTP JSONL inspector            | Yes                                        | Yes                                                                     | Yes                                                     |
| Export, replay, search, pause view    | Yes                                        | Yes                                                                     | Yes                                                     |

Capabilities follow the operating system and your permissions. Unavailable sources are shown in the status bar; hover a badge for details.

TCP and process collectors normally sample every 750 ms. Unix file observations sample about once per second; Unix firewall queries have a five-second pause between rounds. Slow OS commands can extend these intervals. Short-lived activity can be missed.

A Unix file observation says that a regular file descriptor appeared or disappeared. It does **not** establish a file read/write, and it may miss mappings without open descriptors. Unix firewall changes are configuration comparisons; they do not reveal the modifying process or exact change time. TCP endpoints do not identify HTTP requests, traffic volume, DNS names, or which end initiated the connection.

## Run from source

Install current Rust stable. The language minimum is Rust 1.91; the checked-in dependency lockfile is used for builds.

```sh
cargo run --locked --release -j 2
```

The same command works on Windows with the MSVC Rust toolchain, and on Intel/Apple Silicon Macs. Windows needs Visual Studio C++ Build Tools; macOS needs Xcode Command Line Tools.

On Ubuntu/Debian, install the graphical build/runtime dependencies if they are missing:

```sh
sudo apt-get install build-essential pkg-config libx11-dev libxcursor-dev \
  libxrandr-dev libxi-dev libxkbcommon-dev libxkbcommon-x11-0 libwayland-dev \
  libgl1-mesa-dev libegl1-mesa-dev xdg-desktop-portal xdg-desktop-portal-gtk
```

Wayland and X11 are enabled. Linux file dialogs use the desktop portal. A GNOME/KDE portal backend works too. Optional Linux desktop notifications use `notify-send` from `libnotify-bin`. Live kernel firewall monitoring needs `nft` or the iptables utilities and permission to read the rules.

Headless diagnostics work without a display server:

```sh
cargo run --locked -- --version
cargo run --locked -- --snapshot
```

`--snapshot` prints a real JSON process/TCP snapshot. It does not collect firewall or file history.

## Access and source limits

**Windows:** Waymark starts without a UAC prompt. Normal process/TCP monitoring is available under ordinary permissions. For ETW DNS, file, registry and transfer events, use **Run as administrator** if the status says those sources are unavailable. Windows Firewall history availability depends on the event channel. The app does not change firewall rules or audit settings, and does not install a capture service.

**Linux:** Visibility follows /proc permissions and the current network namespace. Unknown socket owners remain unknown. Firewall rule listing often needs existing elevated access. When the kernel rules are unreadable, Waymark can show readable UFW boot settings, defaults, and saved user rules as partial coverage. UFW's boot setting does not establish whether the kernel is enforcing those rules. When nft succeeds, separate legacy iptables rules are outside that source. Waymark never invokes sudo or changes capabilities.

The Linux **DNS** tab uses the systemd-resolved monitor. If it requires authorization, select **Authorize DNS monitoring** and approve the desktop prompt. This authorizes a read-only resolver subscription under the existing system policy. These system-wide resolver events can include cached lookups, lack process IDs, and omit applications that bypass systemd-resolved.

**macOS:** ps/lsof expose the processes the OS permits. Protected processes may remain inaccessible. PF rules usually require elevated read access; the application firewall may still be readable independently. SIP remains enabled. This port does not implement a privileged helper, Endpoint Security entitlement, kernel extension, DNS interception, or Network Extension capture. PF address-table contents, NAT rules, state tables, and other firewall products are outside the implemented sources.

Process IDs can be reused. Linux checks start ticks around descriptor scans; macOS checks the process start time before and after collection, with one-second precision. Identical PID reuse within that same second can remain ambiguous on macOS.

## Use the monitor

Open **Find owner** next to **Activity** to inspect current ownership. Choose **TCP listener** or **UDP socket** and enter a local port to see local addresses, process names, and PIDs. UDP results include sockets with or without a configured peer. Choose **File in use** and enter a file path or use **Browse…** to see which processes the operating system reports for that file. Choose **View activity** to filter the live Event Log to a process, or run **Find** again to refresh the lookup.

Linux checks TCP and UDP sockets in the current network namespace and matches open file descriptors by device and inode. macOS uses the processes visible to `lsof`. Windows uses the TCP and UDP owner tables and Restart Manager. A file lookup can miss uses outside the platform source or Waymark’s permissions.

If a lookup shows an unavailable owner, select **Open as administrator** in **Find owner** to ask the OS to open a separate administrator window. The original capture stays open. Windows uses UAC, Linux requires PolicyKit’s `pkexec` and a desktop authorization agent, and macOS requires opening `/Applications/Waymark.app`. Administrator access does not bypass network namespaces, macOS System Integrity Protection, or Windows protected processes. On Linux, if the desktop file picker is unavailable in the administrator window, enter the path directly.

Use **Event Log** search to find a PID, process, operation, path, endpoint, or matching detail. Combine **Type**, **Process**, **Result**, and **Time range**, remove individual chips, or use **Clear all**. Select a row to inspect its recorded details. **Export view** saves the filtered rows in their displayed order.

For a sampled TCP event with a known owner and both endpoints, **View related activity** shows up to 32 observations for the same process name, PID, local endpoint, and remote endpoint within five minutes of the selected event. That match can span different connections if identifiers were reused. The inspector does not infer a DNS association or connection direction.

**Pause view** freezes the displayed timeline while collection continues. **Replay** opens a previous JSONL capture. On Linux and macOS, choose **Registry** in the **Type** filter and use **Open Registry capture**, or drop a Windows Waymark JSONL capture into that view to start replay filtered to Registry events.

Unavailable live categories remain selectable and show the source or platform limitation. **Files** describes open-file observations on Unix. The firewall badge opens the system-wide firewall view and shows active, partial, or unavailable coverage.

The event queue and retained histories are bounded. The UI keeps up to 20,000 activity events and 2,000 firewall events. If a native dialog stays open, ordinary producers apply backpressure instead of accumulating an unlimited queue. The detailed-event queue has 8,000 slots and reports drops. The application does not promise lossless capture.

### Inspect HTTP content

Use **Requests → Open HAR** for a browser/application HAR file, or **Follow HTTP log** for an application-supplied UTF-8 JSONL stream with one HAR entry per line. Examples are in `examples/`.

The inspector preserves JSON, text, headers, form and hex views. It does not decrypt HTTPS or infer bodies from sockets. Recognized secret fields are masked, but arbitrary content can still contain private information. Imported bodies are excluded from activity exports.

Limits: 32 MiB per archive, 5,000 requests, 2 MiB per JSONL line, 512 KiB per body, and a 40 MiB inspector history budget. Reopen a followed log after rotation.

## Local data

Exports use the platform application-data location resolved by `directories`:

- Linux: `$XDG_DATA_HOME/waymark/exports`, normally `~/.local/share/waymark/exports`.
- macOS: `~/Library/Application Support/io.Waymark.Waymark/exports`.
- Windows: `%LOCALAPPDATA%\\Waymark\\Waymark\\data\\exports`.

After **Export view**, the Event Log shows the saved file's full path and event count, with **Open folder** and **Copy path** actions. Empty results and write errors are reported in the same place. Unix export files are created with owner-only permissions (0600). Existing Trace exports can be selected manually for replay.

No telemetry or automatic upload is added. Exported paths, addresses, domains, and imported request data remain sensitive local content. Native notifications depend on the desktop's notification settings. Closing the window ends capture.

## Build and package

```sh
cargo fmt --all -- --check
cargo test --locked -j 2
cargo clippy --locked --all-targets -j 2 -- -D warnings
cargo build --locked --release -j 2
```

Linux portable archive, using the locally built executable:

```sh
python3 packaging/package.py --target x86_64-unknown-linux-gnu \
  --binary target/release/waymark
```

Add `--deb` to build a Debian installer. Extract the portable archive and run `./waymark`, or run `./install.sh` to install for the current desktop user. The portable installer needs Python 3 and writes only the user's local bin/application directories.

For macOS, run the packaging script **on a Mac** with `aarch64-apple-darwin` or `x86_64-apple-darwin` and add `--dmg`. It creates a Waymark.app zip and disk image. The app receives an ad-hoc signature, not an Apple Developer ID signature or notarization.

For Windows, run PowerShell 7.3+ with the .NET 8 SDK and MSVC Rust toolchain:

```powershell
./packaging/build.ps1
./packaging/verify.ps1
```

This creates `Waymark.exe`, `Waymark.msi`, and SHA-256 checksums. The MSI has separate installer identities and a separate installation directory from Trace. Application startup remains `asInvoker`; installing into Program Files requires the installer's normal Windows permission flow.

GitHub Actions runs **Waymark CI** for formatting and Clippy, and **Waymark packages** for native tests and packages on Linux x64/ARM64, macOS Intel/Apple Silicon, and Windows x64. Both workflows run on pull requests, pushes to `main`, and manual dispatch.

Download installers, archives, and SHA-256 checksums from **Actions → Waymark packages → Artifacts** under `Waymark-<target>`. The package workflow verifies the expected files and checksums before uploading. It also installs the downloaded Linux packages in clean Ubuntu containers and exercises the MSI on a disposable Windows runner. Package output under `dist/` is ignored by Git.

## Validation and source provenance

See [docs/validation.md](docs/validation.md) for what was actually executed in the development environment. Native platform builds, GUI behavior, and installer checks are separate from cross-target Rust type checks.
