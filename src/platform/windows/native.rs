use crate::ownership::{Owner, Report, Transport, matches_port};
use crate::*;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::net::{Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    NetworkManagement::IpHelper::*,
    Networking::WinSock::*,
    System::{Diagnostics::ToolHelp::*, Threading::*},
    UI::{Shell::*, WindowsAndMessaging::*},
};

fn processes() -> Result<Processes, u32> {
    let mut names = Processes::new();
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return Err(GetLastError());
        }
        let mut p = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = Process32FirstW(h, &mut p);
        while ok != 0 {
            if p.th32ProcessID != 0 {
                let len = p
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(p.szExeFile.len());
                names.insert(
                    p.th32ProcessID,
                    (
                        String::from_utf16_lossy(&p.szExeFile[..len]),
                        p.th32ParentProcessID,
                    ),
                );
            }
            ok = Process32NextW(h, &mut p);
        }
        let err = GetLastError();
        CloseHandle(h);
        if err != ERROR_NO_MORE_FILES {
            return Err(err);
        }
    }
    Ok(names)
}
type Socket = (u32, String, String);
fn sockets() -> Result<HashSet<Socket>, u32> {
    tcp_table(TCP_TABLE_OWNER_PID_CONNECTIONS, MIB_TCP_STATE_ESTAB)
}

fn read_udp_owner_table(family: u16) -> Result<Vec<u32>, u32> {
    let mut size = 16384;
    for _ in 0..4 {
        if size > 16 * 1024 * 1024 {
            break;
        }
        let mut buf = vec![0u32; (size as usize).div_ceil(4)];
        let code = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                family as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        match code {
            ERROR_INSUFFICIENT_BUFFER => continue,
            ERROR_SUCCESS if !buf.is_empty() => return Ok(buf),
            ERROR_SUCCESS => return Err(ERROR_INVALID_DATA),
            code => return Err(code),
        }
    }
    Err(ERROR_INSUFFICIENT_BUFFER)
}

fn udp_endpoints(port: u16) -> Result<Vec<(u32, String)>, u32> {
    let mut owners = Vec::new();
    for family in [AF_INET, AF_INET6] {
        let table = read_udp_owner_table(family)?;
        let count = table[0] as usize;
        let rows = &table[1..];
        let row_size = if family == AF_INET {
            size_of::<MIB_UDPROW_OWNER_PID>()
        } else {
            size_of::<MIB_UDP6ROW_OWNER_PID>()
        };
        if count > size_of_val(rows) / row_size {
            return Err(ERROR_INVALID_DATA);
        }
        for index in 0..count {
            // Both owner row types have DWORD alignment and contain only integer fields.
            let (pid, address) = unsafe {
                if family == AF_INET {
                    let row = &*rows.as_ptr().cast::<MIB_UDPROW_OWNER_PID>().add(index);
                    if u16::from_be(row.dwLocalPort as u16) != port {
                        continue;
                    }
                    let address = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                    (row.dwOwningPid, format!("{address}:{port}"))
                } else {
                    let row = &*rows.as_ptr().cast::<MIB_UDP6ROW_OWNER_PID>().add(index);
                    if u16::from_be(row.dwLocalPort as u16) != port {
                        continue;
                    }
                    let address = std::net::SocketAddrV6::new(
                        Ipv6Addr::from(row.ucLocalAddr),
                        port,
                        0,
                        u32::from_be(row.dwLocalScopeId),
                    );
                    (row.dwOwningPid, address.to_string())
                }
            };
            owners.push((pid, address));
        }
    }
    Ok(owners)
}

fn tcp_table(class: TCP_TABLE_CLASS, wanted_state: MIB_TCP_STATE) -> Result<HashSet<Socket>, u32> {
    let mut rows = HashSet::new();
    for family in [AF_INET, AF_INET6] {
        let mut size = 16384;
        for attempt in 0..4 {
            if size > 16 * 1024 * 1024 {
                return Err(ERROR_INSUFFICIENT_BUFFER);
            }
            let mut buf = vec![0u32; (size as usize).div_ceil(4)];
            let err = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    family as u32,
                    class,
                    0,
                )
            };
            if err == ERROR_INSUFFICIENT_BUFFER && attempt < 3 {
                continue;
            }
            if err != 0 {
                return Err(err);
            }
            let port = |v: u32| u16::from_be(v as u16);
            let ip = |v: u32| Ipv4Addr::from(v.to_ne_bytes());
            for i in 0..buf[0] as usize {
                // The table starts with a DWORD count followed by DWORD-aligned rows.
                let (pid, state, local, remote) = unsafe {
                    if family == AF_INET {
                        let r = *buf.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>().add(i);
                        (
                            r.dwOwningPid,
                            r.dwState,
                            format!("{}:{}", ip(r.dwLocalAddr), port(r.dwLocalPort)),
                            format!("{}:{}", ip(r.dwRemoteAddr), port(r.dwRemotePort)),
                        )
                    } else {
                        let r = *buf.as_ptr().add(1).cast::<MIB_TCP6ROW_OWNER_PID>().add(i);
                        (
                            r.dwOwningPid,
                            r.dwState,
                            std::net::SocketAddrV6::new(
                                Ipv6Addr::from(r.ucLocalAddr),
                                port(r.dwLocalPort),
                                0,
                                r.dwLocalScopeId,
                            )
                            .to_string(),
                            format!(
                                "[{}]:{}",
                                Ipv6Addr::from(r.ucRemoteAddr),
                                port(r.dwRemotePort)
                            ),
                        )
                    }
                };
                if state == wanted_state as u32
                    && (pid != 0 || wanted_state == MIB_TCP_STATE_LISTEN)
                {
                    rows.insert((pid, local, remote));
                }
            }
            break;
        }
    }
    Ok(rows)
}

pub(crate) fn port_owners(transport: Transport, port: u16) -> Result<Report, String> {
    let endpoints = match transport {
        Transport::Tcp => {
            tcp_table(TCP_TABLE_OWNER_PID_LISTENER, MIB_TCP_STATE_LISTEN).map(|rows| {
                rows.into_iter()
                    .filter(|(_, local, _)| matches_port(local, port))
                    .map(|(pid, local, _)| (pid, local))
                    .collect()
            })
        }
        Transport::Udp => udp_endpoints(port),
    }
    .map_err(|code| {
        format!(
            "Cannot read Windows {} endpoints: {code}",
            transport.label()
        )
    })?;
    let names = processes().map_err(|code| format!("Cannot read Windows process names: {code}"))?;
    let owners = endpoints
        .into_iter()
        .map(|(pid, endpoint)| Owner {
            pid,
            name: names
                .get(&pid)
                .map_or_else(|| "Unknown process".into(), |entry| entry.0.clone()),
            endpoint,
        })
        .collect();
    Ok(Report {
        owners,
        scope: format!("Windows {} table · IPv4 and IPv6", transport.label()),
    })
}

#[path = "ownership.rs"]
mod file_lookup;
pub(crate) use file_lookup::file_owners;
pub fn snapshot() -> Result<(Processes, Vec<Entry>), String> {
    let names =
        processes().map_err(|code| format!("Cannot read process table: Windows error {code}"))?;
    let current =
        sockets().map_err(|code| format!("Cannot read TCP table: Windows error {code}"))?;
    let mut entries: Vec<_> = current
        .into_iter()
        .map(|(pid, local, remote)| {
            let mut entry = Entry::new(
                "Network",
                names.get(&pid).map(|p| p.0.as_str()).unwrap_or("Unknown"),
                pid,
                "TCP active",
                remote.clone(),
                "Observed",
            );
            entry.detail = format!(
                "Local endpoint: {local}\nRemote endpoint: {remote}\nSource: Windows TCP table snapshot. The table does not identify the direction of initiation."
            );
            entry
        })
        .collect();
    entries.sort_by(|left, right| (left.pid, &left.target).cmp(&(right.pid, &right.target)));
    Ok((names, entries))
}

pub fn watch(tx: Sender<Msg>) {
    let mut old = Processes::new();
    let mut previous = HashSet::new();
    let mut first = true;
    loop {
        let names = match processes() {
            Ok(n) => n,
            Err(code) => {
                let _ = tx.send(Msg::Status(1, format!("Process error {code}")));
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        if tx.send(Msg::Snapshot(names.clone())).is_err() {
            break;
        }
        let emit = |e| {
            let _ = tx.send(Msg::Event(e));
        };
        if !old.is_empty() {
            for (&pid, (name, parent)) in &names {
                if old.get(&pid) != names.get(&pid) {
                    let owner = names.get(parent).map(|p| p.0.as_str()).unwrap_or("Unknown");
                    emit(Entry::new(
                        "Process",
                        name,
                        pid,
                        "Started",
                        format!("Parent: {owner} ({parent})"),
                        "Observed",
                    ));
                    if *parent != 0 {
                        emit(Entry::new(
                            "Process",
                            owner,
                            *parent,
                            "Child started",
                            format!("{name} ({pid})"),
                            "Observed",
                        ));
                    }
                }
            }
            for (&pid, (name, _)) in &old {
                if !names.contains_key(&pid) {
                    emit(Entry::new(
                        "Process",
                        name,
                        pid,
                        "Exited",
                        name.clone(),
                        "Observed",
                    ));
                }
            }
        }
        match sockets() {
            Ok(current) => {
                for (new, set, table) in [
                    (true, current.difference(&previous), &names),
                    (false, previous.difference(&current), &old),
                ] {
                    for (pid, local, remote) in set {
                        let mut e = Entry::new(
                            "Network",
                            table.get(pid).map(|p| p.0.as_str()).unwrap_or("Unknown"),
                            *pid,
                            if !new {
                                "TCP ended"
                            } else if first {
                                "TCP active"
                            } else {
                                "TCP opened"
                            },
                            remote.clone(),
                            "Observed",
                        );
                        e.detail = format!(
                            "Local endpoint: {local}\nRemote endpoint: {remote}\nSource: Windows TCP table (750 ms sampling)"
                        );
                        emit(e);
                    }
                }
                previous = current;
                first = false;
                let _ = tx.send(Msg::Status(1, "TCP + processes".into()));
            }
            Err(code) => {
                let _ = tx.send(Msg::Status(1, format!("TCP error {code}")));
            }
        }
        old = names;
        thread::sleep(Duration::from_millis(750));
    }
}

pub fn elevated() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

#[path = "administrator.rs"]
pub(crate) mod administrator;

pub struct Tray(NOTIFYICONDATAW);
fn fill(dst: &mut [u16], s: &str) {
    dst.fill(0);
    for (d, v) in dst.iter_mut().zip(s.encode_utf16()) {
        *d = v
    }
    *dst.last_mut().unwrap() = 0;
}
impl Tray {
    pub fn new(cc: &eframe::CreationContext) -> Self {
        let mut data = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as _,
            uID: 1,
            uFlags: NIF_ICON | NIF_TIP,
            ..Default::default()
        };
        if let Ok(h) = cc.window_handle()
            && let RawWindowHandle::Win32(w) = h.as_raw()
        {
            data.hWnd = w.hwnd.get() as _;
        }
        fill(&mut data.szTip, "Waymark • Firewall monitoring");
        unsafe {
            data.hIcon = LoadImageW(
                windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null()),
                1usize as _,
                IMAGE_ICON,
                GetSystemMetrics(SM_CXSMICON),
                GetSystemMetrics(SM_CYSMICON),
                LR_SHARED,
            );
            if data.hIcon.is_null() {
                data.hIcon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
            }
            Shell_NotifyIconW(NIM_ADD, &data);
        }
        Self(data)
    }
    pub fn alert(&mut self, title: &str, body: &str) -> bool {
        Self::notify(self.window(), title, body)
    }
    pub fn window(&self) -> isize {
        self.0.hWnd as isize
    }
    pub fn notify(hwnd: isize, title: &str, body: &str) -> bool {
        let d = &mut NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as _,
            uID: 1,
            hWnd: hwnd as _,
            ..Default::default()
        };
        d.uFlags = NIF_INFO;
        d.dwInfoFlags = NIIF_INFO;
        fill(&mut d.szInfoTitle, title);
        fill(&mut d.szInfo, body);
        unsafe { Shell_NotifyIconW(NIM_MODIFY, d) != 0 }
    }
}
impl Drop for Tray {
    fn drop(&mut self) {
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &self.0);
        }
    }
}
pub fn icon(pid: u32) -> Option<ColorImage> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut path = [0u16; 1024];
        let mut len = 1023;
        let ok = QueryFullProcessImageNameW(h, 0, path.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok == 0 {
            return None;
        }
        let mut info = SHFILEINFOW::default();
        if SHGetFileInfoW(
            path.as_ptr(),
            0,
            &mut info,
            size_of::<SHFILEINFOW>() as _,
            SHGFI_ICON,
        ) == 0
        {
            return None;
        }
        let dc = CreateCompatibleDC(std::ptr::null_mut());
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as _,
                biWidth: 32,
                biHeight: -32,
                biPlanes: 1,
                biBitCount: 32,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = std::ptr::null_mut();
        let bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
        let mut image = None;
        if !bmp.is_null() {
            let old = SelectObject(dc, bmp);
            std::ptr::write_bytes(bits.cast::<u8>(), 0, 4096);
            DrawIconEx(
                dc,
                0,
                0,
                info.hIcon,
                32,
                32,
                0,
                std::ptr::null_mut(),
                DI_NORMAL,
            );
            GdiFlush();
            let raw = std::slice::from_raw_parts_mut(bits.cast::<u8>(), 4096);
            for px in raw.chunks_exact_mut(4) {
                px.swap(0, 2);
            }
            if raw.iter().any(|v| *v != 0) {
                image = Some(ColorImage::from_rgba_premultiplied([32, 32], raw));
            }
            SelectObject(dc, old);
            DeleteObject(bmp);
        }
        DeleteDC(dc);
        DestroyIcon(info.hIcon);
        image
    }
}
#[test]
#[ignore = "requires readable Windows Firewall history on the host"]
fn live_sources() {
    let history = firewall::history();
    println!("Loaded {} events", history.len());
    assert!(!history.is_empty());
    assert!(history.iter().all(|e| !e.alert));
    assert!(processes().unwrap().contains_key(&std::process::id()));
    assert!(sockets().is_ok());
}

#[test]
fn loopback_owner() {
    use std::net::{TcpListener, TcpStream};
    let server = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = server.local_addr().unwrap();
    let client = TcpStream::connect(addr).unwrap();
    let (_socket, _) = server.accept().unwrap();
    assert!(sockets().unwrap().contains(&(
        std::process::id(),
        client.local_addr().unwrap().to_string(),
        addr.to_string()
    )));
    let report = port_owners(Transport::Tcp, addr.port()).unwrap();
    assert!(
        report
            .owners
            .iter()
            .any(|owner| { owner.pid == std::process::id() && owner.endpoint == addr.to_string() })
    );
}

#[test]
fn live_udp_owner() {
    use std::net::UdpSocket;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let address = socket.local_addr().unwrap();
    let report = port_owners(Transport::Udp, address.port()).unwrap();
    assert!(
        report.owners.iter().any(|owner| {
            owner.pid == std::process::id() && owner.endpoint == address.to_string()
        })
    );
}
pub fn choose_log(hwnd: isize, dir: &std::path::Path) -> Option<std::path::PathBuf> {
    choose_file(hwnd, dir, "Waymark logs (*.jsonl)\0*.jsonl\0\0")
}
pub fn choose_file(hwnd: isize, dir: &std::path::Path, filter: &str) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::UI::Controls::Dialogs::*;
    let mut path = vec![0u16; 32768];
    let initial: Vec<_> = dir.as_os_str().encode_wide().chain([0]).collect();
    let filter: Vec<_> = filter.encode_utf16().collect();
    let mut dialog = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd as _,
        lpstrFilter: filter.as_ptr(),
        lpstrFile: path.as_mut_ptr(),
        nMaxFile: path.len() as u32,
        lpstrInitialDir: initial.as_ptr(),
        Flags: OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };
    if unsafe { GetOpenFileNameW(&mut dialog) } == 0 {
        return None;
    }
    let len = path.iter().position(|&v| v == 0)?;
    Some(std::ffi::OsString::from_wide(&path[..len]).into())
}

pub fn open_folder(dir: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
    let mut root = [0u16; 260];
    let len = unsafe { GetWindowsDirectoryW(root.as_mut_ptr(), root.len() as u32) } as usize;
    if len == 0 || len >= root.len() {
        return Err(std::io::Error::last_os_error());
    }
    let windows = std::path::PathBuf::from(std::ffi::OsString::from_wide(&root[..len]));
    std::fs::create_dir_all(dir)?;
    std::process::Command::new(windows.join("explorer.exe"))
        .arg(dir)
        .spawn()?;
    Ok(())
}
