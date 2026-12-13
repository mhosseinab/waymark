# Validation record

## GitHub package workflows

`actionlint` passed for **Waymark CI** and **Waymark packages**. The Linux x64 path built a portable archive and Debian package in an isolated local directory. Both included the project license and launcher assets. The release executable and the executable extracted from the Debian package passed the native snapshot smoke test. The artifact verifier accepted the intact packages and rejected both a missing package and a changed checksum.

The GitHub repository had no default branch or workflow runs when checked. The hosted container installs and the native Windows and macOS package jobs have yet to run.

## Event Log export feedback

On Linux under Xvfb, **Export view** saved exactly six filtered events in display order with owner-only permissions. The confirmation showed the saved path, copied that exact path to the X11 clipboard, and passed its parent directory to a test file-manager launcher. An empty view produced no file. An intentionally blocked export directory produced an inline error and preserved the earlier export.

## Event Log desktop redesign

The Linux desktop UI was checked under Xvfb at 1440 × 884 and at the 1020 × 660 minimum. A fixture loaded through the Replay picker exercised all four filters, PID and endpoint search, and clearing filters. Combining Network, Firefox, Observed, the last 30 seconds, and a local port search produced exactly three expected JSONL rows. Clearing the filters restored all ten rows. Filtering for Unavailable produced one row.

The related-activity panel showed only observations for the selected process name, PID, and both endpoints inside its five-minute window. The fixture also included a DNS event and TCP observations with the same remote address and a different process or local port. Tests cover filter composition, bounded matching, and validation of scoped IPv6 endpoints.

All 30 Rust tests, formatting, and strict Clippy passed. Windows x64 GNU and macOS Apple Silicon passed Rust cross-checks. Native Windows and macOS rendering and installer behavior were outside this run.

The final Linux x64 Debian package and portable archive matched their published checksums. Both contained the final executable and the Figma logo SVG. The extracted Debian launcher passed desktop-file validation, and its executable passed the process/TCP snapshot smoke test.

## DNS authorization and Registry replay

On Linux, all 28 Rust tests passed, including a Varlink socket test that checks the noninteractive request and the explicitly authorized request through to a DNS event. The Linux DNS tab displayed its authorization action with the host's default policy. The approved subscription was exercised against the test socket. No authentication was approved on the host.

An Xvfb run used a test file picker to open a mixed DNS/Registry JSONL capture from the Registry tab. Replay stayed on Registry, and export contained only the Registry event. Formatting, Clippy, and Windows x64 GNU and macOS Apple Silicon cross-target checks passed.

## Firewall, platform icons, and capture tabs

Checked on Ubuntu 26.04.1 x86_64 with Rust 1.98.1 on 2026-12-13.

- Formatting, Clippy with warnings denied, and all 27 Rust tests passed. The test suite included real loopback TCP ownership and open-file descriptor sampling. A fixture verified the conversion of systemd-resolved results into DNS events without a process ID.
- Under Xvfb, Waymark showed the Linux penguin and opened the Firewall, DNS, Registry, Network, and Files views. Process search, pause/resume, and opening the HTTP inspector were exercised. Filtered JSONL exports contained the UFW configuration, a real loopback connection, and a sampled regular file. Exporting an empty view created no file.
- Native Linux could read UFW settings but could not read kernel rules or the saved UFW user rule files under the test account. The firewall view reported partial coverage. The systemd-resolved monitor required authorization, and the DNS view reported that failure. No privileges or firewall configuration were changed.
- Cross-target Rust checks passed for Windows x64 GNU, macOS Apple Silicon, and Linux ARM64. Native Windows and macOS visuals, tracing, and installers were outside this run, as were Linux desktop portal dialogs and desktop notification delivery.
- The optimized Linux executable passed the process/TCP snapshot smoke test and was packaged as a portable archive and a Debian package. Both checksums matched, both extracted binaries matched the release executable, and the binary extracted from the Debian package passed the smoke test.

## Earlier validation

Development environment: Linux x86_64 (Debian 13), Rust 1.100.1, checked on 2026-12-13.

### Executed successfully

- `cargo fmt --all -- --check`.
- `cargo test --locked -j 2`: **26 tests passed**, no failures or ignored tests on Linux.
- `cargo clippy --locked --all-targets -j 2 -- -D warnings`.
- `cargo build --locked --release -j 2`: optimized Linux executable built.
- `python3 packaging/smoke.py target/release/waymark`: the release executable identified itself and returned a real process/TCP snapshot containing its own PID.
- Live Linux integration tests opened a loopback TCP connection and verified process ownership, and opened a regular file and verified its descriptor/path.
- Deterministic fixtures cover Linux IPv4/IPv6 parsing, macOS ps/lsof output, process names with spaces, PID reuse, reparenting, malformed socket output, file descriptor replacement, firewall counter normalization, actual rule changes, HAR secret masking, partial JSONL lines, and export/replay round trips.
- Subprocess tests verify bounded output, timeout cleanup, and preserving stderr/exit status.
- Cross-target Rust checks passed for `x86_64-pc-windows-msvc`, `x86_64-pc-windows-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, and `aarch64-unknown-linux-gnu`.
- Linux portable archive and `.deb` package built. The package computes its glibc dependency from the actual ELF version requirements; this local build declares glibc >= 2.39.
- Linux desktop entries validated, and installed launch commands were exercised through GLib with paths containing spaces, quotes, dollar signs, backslashes, percent signs, equals signs, backticks, newlines and tabs.
- GitHub Actions YAML, Python packaging syntax, Linux installer shell syntax, and WiX XML parsed successfully.

### What those checks do not prove

Cross-target `cargo check` verifies Rust code and dependency compatibility. It does not link a native Windows/macOS application, run OS services, exercise native dialogs/notifications, or validate installers.

A local graphical launch could not be completed: this execution host has no active display and the attempted virtual X server could not establish its listening sockets. GUI interaction is therefore not claimed as tested here.

Native macOS runtime tests, Windows ETW/firewall runtime tests, MSI installation/removal, macOS `.app`/DMG creation and signing, and Linux ARM64 runtime checks require their native runners. The five-platform workflow defines these build/test/package jobs, but a workflow definition alone is not evidence that they passed.

No privileged firewall configuration was changed to run tests. This environment did not provide readable nftables/PF/Windows firewall sources. Firewall comparison behavior is verified with parser fixtures; privileged live-source access remains an OS/environment check.

No Apple Developer ID notarization or Windows Authenticode signing was performed. macOS packaging uses an ad-hoc signature only.
