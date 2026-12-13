use crate::*;
use std::ptr::null;
use windows_sys::Win32::{
    Foundation::*,
    System::{EventLog::*, Threading::*},
};

const CHANNEL: &str = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall";

fn label(id: u32) -> String {
    match id {
        2004 | 2071 | 2097 | 2090 => "Rule added",
        2005 | 2073 | 2099 | 2091 => "Rule modified",
        2006 | 2052 | 2092 => "Rule deleted",
        2007 | 2072 | 2098 => "Rule loaded",
        2002 | 2003 | 2082 | 2083 | 2088 | 2089 | 2101 | 2102 => "Setting changed",
        2008 => "Policy changed",
        2010 => "Profile changed",
        2011 => "Notice failed",
        2095 => "VM registered",
        2096 => "VM removed",
        2032 => "Firewall reset",
        2033 => "All rules deleted",
        2084 => "Duplicate rule",
        2085 => "Port created",
        2086 => "Port updated",
        2087 => "Port deleted",
        _ => return format!("Firewall #{id}"),
    }
    .into()
}

fn decode(xml: &str) -> Option<Entry> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let find = |name: &str| doc.descendants().find(|n| n.has_tag_name(name));
    let id = find("EventID")?.text()?.parse().ok()?;
    let data = |name: &str| {
        doc.descendants()
            .find(|n| n.attribute("Name") == Some(name))
            .and_then(|n| n.text())
            .unwrap_or("")
    };
    let actor = data("ModifyingApplication")
        .rsplit('\\')
        .next()
        .filter(|v| !v.is_empty() && *v != "-")
        .unwrap_or("Unknown actor");
    let target = [
        "RuleName",
        "SettingName",
        "Setting",
        "ApplicationPath",
        "InterfaceName",
        "RuleId",
        "FriendlyName",
        "PortName",
    ]
    .iter()
    .map(|s| data(s))
    .find(|s| !s.is_empty())
    .map(str::to_owned)
    .unwrap_or_else(|| format!("Windows Firewall • Event {id}"));
    let result = match data("ErrorCode") {
        "" => "Recorded",
        "0" | "0x0" => "Success",
        v => v,
    };
    let mut e = Entry::new("Firewall", actor, 0, &label(id), target, result);
    e.time = chrono::DateTime::parse_from_rfc3339(find("TimeCreated")?.attribute("SystemTime")?)
        .ok()?
        .timestamp_millis();
    e.detail = format!(
        "Windows Firewall   •   Event {id}   •   Record {}\n",
        find("EventRecordID")?.text()?
    );
    for n in doc.descendants().filter(|n| n.has_tag_name("Data")) {
        if let Some(v) = n.text() {
            e.detail.push_str(&format!(
                "\n{}  =  {v}",
                n.attribute("Name").unwrap_or("Data")
            ))
        }
    }
    e.alert = !matches!(id, 2000 | 2001 | 2007 | 2072 | 2098 | 2085..=2087);
    Some(e)
}

struct Log(isize);
impl Drop for Log {
    fn drop(&mut self) {
        unsafe {
            EvtClose(self.0);
        }
    }
}
fn next(log: &Log, metadata: &Log, timeout: u32) -> Result<Option<Entry>, u32> {
    unsafe {
        let mut h = 0;
        let mut count = 0;
        if EvtNext(log.0, 1, &mut h, timeout, 0, &mut count) == 0 {
            return match GetLastError() {
                ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT => Ok(None),
                err => Err(err),
            };
        }
        let item = Log(h);
        let mut size = 0;
        EvtRender(
            0,
            item.0,
            EvtRenderEventXml,
            0,
            std::ptr::null_mut(),
            &mut size,
            &mut count,
        );
        let mut buf = vec![0u16; size as usize / 2];
        if EvtRender(
            0,
            item.0,
            EvtRenderEventXml,
            size,
            buf.as_mut_ptr().cast(),
            &mut size,
            &mut count,
        ) == 0
        {
            return Err(GetLastError());
        }
        let mut e = decode(String::from_utf16_lossy(&buf).trim_end_matches('\0'))
            .ok_or(ERROR_INVALID_DATA)?;
        if metadata.0 != 0 {
            let mut msg = vec![0u16; 8192];
            if EvtFormatMessage(
                metadata.0,
                item.0,
                0,
                0,
                null(),
                EvtFormatMessageEvent,
                msg.len() as _,
                msg.as_mut_ptr(),
                &mut size,
            ) != 0
            {
                let desc = String::from_utf16_lossy(&msg[..size.saturating_sub(1) as usize]);
                e.detail = format!("{}\n\n{}", desc.trim(), e.detail);
            }
        }
        Ok(Some(e))
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn metadata() -> Log {
    Log(unsafe {
        EvtOpenPublisherMetadata(
            0,
            wide("Microsoft-Windows-Windows Firewall With Advanced Security").as_ptr(),
            null(),
            0,
            0,
        )
    })
}
pub fn history() -> Vec<Entry> {
    let log = Log(unsafe {
        EvtQuery(
            0,
            wide(CHANNEL).as_ptr(),
            wide("*").as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    });
    let mut rows = vec![];
    let meta = metadata();
    if log.0 != 0 {
        while let Ok(Some(mut e)) = next(&log, &meta, 1000) {
            e.alert = false;
            rows.push(e);
            if rows.len() == 120 {
                break;
            }
        }
    }
    rows.reverse();
    rows
}
pub static ALERTS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
pub fn listen(tx: Sender<Msg>, hwnd: isize) {
    let mut first = true;
    let meta = metadata();
    loop {
        let signal = unsafe { CreateEventW(null(), 0, 0, null()) };
        let sub = Log(unsafe {
            EvtSubscribe(
                0,
                signal,
                wide(CHANNEL).as_ptr(),
                wide("*").as_ptr(),
                0,
                null(),
                None,
                EvtSubscribeToFutureEvents | EvtSubscribeStrict,
            )
        });
        let mut error = unsafe { GetLastError() };
        if sub.0 != 0 {
            if tx.send(Msg::Status(0, "Firewall live".into())).is_err() {
                return;
            }
            if first {
                for e in history() {
                    let _ = tx.send(Msg::Event(e));
                }
                first = false;
            }
            loop {
                match next(&sub, &meta, 0) {
                    Ok(Some(e)) => {
                        if e.alert
                            && ALERTS.load(std::sync::atomic::Ordering::Relaxed)
                            && !native::Tray::notify(
                                hwnd,
                                &format!("Waymark • {}", e.op),
                                &format!("{}\n{}", e.app, e.target),
                            )
                        {
                            let _ =
                                tx.send(Msg::Warning("Windows notification unavailable".into()));
                        }
                        if tx.send(Msg::Event(e)).is_err() {
                            return;
                        }
                    }
                    Ok(None) => unsafe {
                        WaitForSingleObject(signal, 1000);
                    },
                    Err(code) => {
                        error = code;
                        break;
                    }
                }
            }
        }
        drop(sub);
        unsafe {
            CloseHandle(signal);
        }
        if tx
            .send(Msg::Status(
                0,
                format!("Firewall offline ({error}) • retrying"),
            ))
            .is_err()
        {
            break;
        }
        thread::sleep(Duration::from_secs(5));
    }
}
#[test]
fn actor_is_not_target() {
    let xml = r#"<Event><EventID>2099</EventID><EventRecordID>100</EventRecordID><TimeCreated SystemTime="2026-01-01T00:00:00Z"/><Data Name="ApplicationPath">game.exe</Data><Data Name="ModifyingApplication">C:\setup.exe</Data><Data Name="RuleName">Game</Data></Event>"#;
    let e = decode(xml).unwrap();
    assert_eq!(e.app, "setup.exe");
    assert!(e.alert);
    assert_eq!(e.op, "Rule modified");
    assert_eq!(
        decode(&xml.replace("ModifyingApplication", "Other"))
            .unwrap()
            .app,
        "Unknown actor"
    );
}

#[test]
fn rule_actions() {
    for id in [2004, 2071, 2097] {
        assert_eq!(label(id), "Rule added");
    }
    for id in [2005, 2073, 2099] {
        assert_eq!(label(id), "Rule modified");
    }
    for id in [2006, 2052] {
        assert_eq!(label(id), "Rule deleted");
    }
    assert_eq!(label(2032), "Firewall reset");
}
