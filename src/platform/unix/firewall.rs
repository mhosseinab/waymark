//! Read-only firewall configuration observations. These are snapshots, not audit
//! records: they cannot identify the modifying process or exact change time.
use crate::*;
#[cfg(any(target_os = "linux", test))]
use serde_json::Value;
use std::{
    process::Command,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

pub static ALERTS: AtomicBool = AtomicBool::new(true);
const INTERVAL: Duration = Duration::from_secs(5);
const OUTPUT_LIMIT: usize = 4 * 1024 * 1024;
const DETAIL_LIMIT: usize = 48 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    source: &'static str,
    rules: String,
    scope: &'static str,
}

#[cfg(target_os = "linux")]
const UFW_CONFIG: &str = "UFW configuration";
#[cfg(target_os = "linux")]
const UFW_RULES: &str = "UFW saved rules";

#[derive(Default)]
struct Observation {
    snapshots: Vec<Snapshot>,
    unavailable: Vec<String>,
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let mut command = Command::new(program);
    command.args(args).env("LC_ALL", "C");
    let output = crate::command::output(&mut command, Duration::from_secs(3), OUTPUT_LIMIT)
        .map_err(|error| format!("{program}: {error}"))?;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        let error = error.trim();
        return Err(format!(
            "{program}: {}",
            if error.is_empty() {
                output.status.to_string()
            } else {
                error.chars().take(240).collect()
            }
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| format!("{program}: non-UTF-8 output"))
}

// Match the nft JSON schema; remove only known run-time values, never a quota's
// configured byte limit. `--stateless` also asks nft to omit run-time state.
// https://netfilter.org/projects/nftables/manpage.html
#[cfg(any(target_os = "linux", test))]
fn normalize_nft(text: &str) -> Result<String, String> {
    fn clean(value: &mut Value) {
        match value {
            Value::Array(values) => {
                values.retain(|v| v.get("metainfo").is_none());
                for value in values {
                    clean(value);
                }
            }
            Value::Object(object) => {
                if let Some(Value::Object(counter)) = object.get_mut("counter") {
                    counter.remove("packets");
                    counter.remove("bytes");
                }
                if let Some(Value::Object(quota)) = object.get_mut("quota") {
                    quota.remove("used");
                }
                for value in object.values_mut() {
                    clean(value);
                }
            }
            _ => {}
        }
    }
    let mut value: Value = serde_json::from_str(text).map_err(|e| format!("nft JSON: {e}"))?;
    if !value.get("nftables").is_some_and(Value::is_array) {
        return Err("nft JSON is missing its nftables array".into());
    }
    clean(&mut value);
    serde_json::to_string_pretty(&value).map_err(|e| e.to_string())
}

// iptables-save includes timestamps in comment lines and packet counters on
// chain declarations even when -c is omitted. Neither is a policy change.
#[cfg(any(target_os = "linux", test))]
fn normalize_iptables(text: &str) -> String {
    text.lines()
        .filter_map(|line| {
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            if line.starts_with(':') {
                let mut fields = line.split_whitespace();
                return Some(format!(
                    "{} {}",
                    fields.next().unwrap_or(""),
                    fields.next().unwrap_or("")
                ));
            }
            Some(line.to_owned())
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(target_os = "linux")]
fn ufw_file(path: &str) -> Result<String, String> {
    use std::{fs::File, io::Read};

    let read = || -> std::io::Result<String> {
        let file = File::open(path)?;
        let mut contents = String::new();
        file.take(OUTPUT_LIMIT as u64 + 1)
            .read_to_string(&mut contents)?;
        if contents.len() > OUTPUT_LIMIT {
            return Err(std::io::Error::other("configuration exceeds size limit"));
        }
        Ok(contents)
    };
    read().map_err(|error| format!("{path}: {error}"))
}

#[cfg(target_os = "linux")]
fn ufw_settings(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
}

#[cfg(target_os = "linux")]
fn read_ufw(observation: &mut Observation) {
    let configuration = (|| {
        let config = ufw_file("/etc/ufw/ufw.conf")?;
        if !ufw_settings(&config).any(|line| matches!(line, "ENABLED=yes" | "ENABLED=no")) {
            return Err("/etc/ufw/ufw.conf: missing valid boot setting".into());
        }
        let defaults = ufw_file("/etc/default/ufw")?;
        Ok(format!(
            "/etc/ufw/ufw.conf:\n{}\n\n/etc/default/ufw:\n{}",
            ufw_settings(&config).collect::<Vec<_>>().join("\n"),
            ufw_settings(&defaults).collect::<Vec<_>>().join("\n")
        ))
    })();
    match configuration {
        Ok(rules) => observation.snapshots.push(Snapshot {
            source: UFW_CONFIG,
            rules,
            scope: "UFW boot settings and defaults on disk. ENABLED is the boot setting. Kernel enforcement is unverified.",
        }),
        Err(error) => {
            observation.unavailable.push(error);
            return;
        }
    }

    let saved = (|| {
        let ipv4 = ufw_file("/etc/ufw/user.rules")?;
        let ipv6 = ufw_file("/etc/ufw/user6.rules")?;
        Ok(format!(
            "IPv4:\n{}\n\nIPv6:\n{}",
            normalize_iptables(&ipv4),
            normalize_iptables(&ipv6)
        ))
    })();
    match saved {
        Ok(rules) => observation.snapshots.push(Snapshot {
            source: UFW_RULES,
            rules,
            scope: "UFW saved user rules on disk. Kernel enforcement is unverified. Rules managed outside the UFW user rule files are outside this source.",
        }),
        Err(error) => observation.unavailable.push(error),
    }
}

#[cfg(target_os = "linux")]
fn read() -> Observation {
    let mut observation = Observation::default();
    match run(
        "nft",
        &["--stateless", "--numeric", "--json", "list", "ruleset"],
    )
    .and_then(|text| normalize_nft(&text))
    {
        Ok(rules) => {
            observation.snapshots.push(Snapshot {
                source: "nftables",
                rules,
                scope: "Current network namespace nftables ruleset. Separate legacy iptables rules and other firewalls are outside this source.",
            });
            return observation;
        }
        Err(error) => observation.unavailable.push(error),
    }
    for (program, source) in [
        ("iptables-save", "iptables IPv4"),
        ("ip6tables-save", "iptables IPv6"),
    ] {
        match run(program, &[]) {
            Ok(text) => observation.snapshots.push(Snapshot {
                source,
                rules: normalize_iptables(&text),
                scope: "iptables-save rules in the current network namespace. The nftables source is unavailable; this is partial firewall coverage.",
            }),
            Err(error) => observation.unavailable.push(error),
        }
    }
    if observation.snapshots.is_empty() {
        read_ufw(&mut observation);
    }
    observation
}

#[cfg(target_os = "macos")]
fn read() -> Observation {
    let mut observation = Observation::default();
    let pf = (|| {
        let rules = run("/sbin/pfctl", &["-a", "*", "-sr"])?;
        let status = run("/sbin/pfctl", &["-si"])?;
        // The remainder of -si contains durations and traffic counters.
        let state = status
            .lines()
            .find(|line| line.starts_with("Status:"))
            .and_then(|line| line.split_whitespace().nth(1))
            .ok_or_else(|| "pfctl did not report its enabled/disabled state".to_owned())?;
        Ok::<_, String>(format!("Status: {state}\n{}", rules.trim_end()))
    })();
    match pf {
        Ok(rules) => observation.snapshots.push(Snapshot {
            source: "macOS PF",
            rules,
                scope: "PF filter rules, including readable anchors, and enabled state. NAT rules, address-table contents, state tables and other Network Extension filters are outside this source.",
        }),
        Err(error) => observation.unavailable.push(error),
    }
    let app = (|| {
        let mut sections = Vec::new();
        for flag in [
            "--getglobalstate",
            "--getblockall",
            "--getallowsigned",
            "--getstealthmode",
            "--listapps",
        ] {
            sections.push(format!(
                "{flag}\n{}",
                run("/usr/libexec/ApplicationFirewall/socketfilterfw", &[flag])?.trim_end()
            ));
        }
        Ok::<_, String>(sections.join("\n\n"))
    })();
    match app {
        Ok(rules) => observation.snapshots.push(Snapshot {
            source: "macOS application firewall",
            rules,
                scope: "Application firewall global settings and the application list, including policy details when supplied by socketfilterfw. Other Network Extension filters are outside this source.",
        }),
        Err(error) => observation.unavailable.push(error),
    }
    observation
}

fn excerpt(text: &str) -> String {
    if text.len() <= DETAIL_LIMIT {
        return text.to_owned();
    }
    let end = text.floor_char_boundary(DETAIL_LIMIT);
    format!(
        "{}\n[Display truncated; the full snapshot was used for comparison.]",
        &text[..end]
    )
}

fn event(previous: Option<&Snapshot>, current: &Snapshot) -> Option<Entry> {
    if previous.is_some_and(|old| old.rules == current.rules) {
        return None;
    }
    #[cfg(target_os = "linux")]
    let is_settings = current.source == UFW_CONFIG;
    #[cfg(not(target_os = "linux"))]
    let is_settings = false;
    let operation = match (is_settings, previous.is_some()) {
        (true, true) => "Configuration changed (sampled)",
        (true, false) => "Configuration observed",
        (false, true) => "Rules changed (sampled)",
        (false, false) => "Rules observed",
    };
    let mut entry = Entry::new(
        "Firewall",
        "Unknown actor",
        0,
        operation,
        current.source.into(),
        "Snapshot",
    );
    entry.alert = previous.is_some();
    entry.detail = format!(
        "Source: {}\n{}\n\nRead-only polling every 5 seconds after each query. Changes between samples can be missed. The timestamp is the observation time; the modifying process and exact change time are unknown. Packet/byte counters are excluded.\n\n{}Current snapshot:\n{}",
        current.source,
        current.scope,
        previous
            .map(|old| format!("Previous snapshot:\n{}\n\n", excerpt(&old.rules)))
            .unwrap_or_default(),
        excerpt(&current.rules),
    );
    Some(entry)
}

pub fn listen(tx: Sender<Msg>, hwnd: isize) {
    let mut previous = HashMap::<&'static str, Snapshot>::new();
    loop {
        let observation = read();
        let sources = observation
            .snapshots
            .iter()
            .map(|s| s.source)
            .collect::<Vec<_>>()
            .join(" + ");
        let status = if sources.is_empty() {
            format!(
                "Firewall unavailable • {}",
                observation.unavailable.join("; ")
            )
        } else if observation.unavailable.is_empty() {
            format!("Firewall polling • {sources}")
        } else {
            format!(
                "Firewall partial • {sources} • {}",
                observation.unavailable.join("; ")
            )
        };
        // Send a heartbeat too, so the worker exits when the window is closed.
        if tx.send(Msg::Status(0, status.clone())).is_err() {
            return;
        }
        for snapshot in observation.snapshots {
            if let Some(entry) = event(previous.get(snapshot.source), &snapshot) {
                if entry.alert
                    && ALERTS.load(Relaxed)
                    && !native::Tray::notify(
                        hwnd,
                        "Waymark • Firewall configuration changed",
                        snapshot.source,
                    )
                    && tx
                        .send(Msg::Warning(
                            "Desktop notification unavailable; firewall change was recorded".into(),
                        ))
                        .is_err()
                {
                    return;
                }
                if tx.send(Msg::Event(entry)).is_err() {
                    return;
                }
            }
            previous.insert(snapshot.source, snapshot);
        }
        thread::sleep(INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nft_counter_changes_do_not_look_like_policy_changes() {
        let first = r#"{"nftables":[{"metainfo":{"version":"1"}},{"rule":{"family":"inet","table":"filter","chain":"input","expr":[{"counter":{"packets":2,"bytes":300}},{"quota":{"bytes":100000,"used":300}}]}}]}"#;
        let next = first
            .replace("\"version\":\"1\"", "\"version\":\"2\"")
            .replace("\"packets\":2", "\"packets\":8")
            .replace("\"bytes\":300", "\"bytes\":1200")
            .replace("\"used\":300", "\"used\":1200");
        assert_eq!(normalize_nft(first).unwrap(), normalize_nft(&next).unwrap());
        assert_ne!(
            normalize_nft(first).unwrap(),
            normalize_nft(&first.replace("100000", "200000")).unwrap()
        );
        assert!(normalize_nft("{}").is_err());
    }

    #[test]
    fn iptables_counters_and_generated_timestamps_are_ignored() {
        let first = "# Generated at Monday\n*filter\n:INPUT ACCEPT [12:800]\n-A INPUT -p tcp --dport 443 -j ACCEPT\nCOMMIT\n# Completed Monday\n";
        let next = first
            .replace("Monday", "Tuesday")
            .replace("[12:800]", "[300:90000]");
        assert_eq!(normalize_iptables(first), normalize_iptables(&next));
        assert_ne!(
            normalize_iptables(first),
            normalize_iptables(&first.replace("443", "80"))
        );
    }

    #[test]
    fn named_nft_counters_are_stateless_but_rule_order_is_retained() {
        let before = r#"{"nftables":[{"counter":{"family":"inet","table":"filter","name":"hits","packets":2,"bytes":300}},{"rule":{"expr":[{"accept":null}]}},{"rule":{"expr":[{"drop":null}]}}]}"#;
        let counters = before
            .replace("\"packets\":2", "\"packets\":9")
            .replace("\"bytes\":300", "\"bytes\":900");
        assert_eq!(
            normalize_nft(before).unwrap(),
            normalize_nft(&counters).unwrap()
        );
        let changed_order = before
            .replace("accept", "temporary")
            .replace("drop", "accept")
            .replace("temporary", "drop");
        assert_ne!(
            normalize_nft(before).unwrap(),
            normalize_nft(&changed_order).unwrap()
        );
    }

    #[test]
    fn baselines_are_not_alerts_and_unchanged_rules_are_quiet() {
        let before = Snapshot {
            source: "test",
            rules: "allow tcp 443".into(),
            scope: "test rules",
        };
        assert!(!event(None, &before).unwrap().alert);
        assert!(event(Some(&before), &before).is_none());
        let after = Snapshot {
            rules: "deny tcp 443".into(),
            ..before.clone()
        };
        let changed = event(Some(&before), &after).unwrap();
        assert!(changed.alert);
        assert_eq!(changed.pid, 0);
        assert_eq!(changed.app, "Unknown actor");
        assert!(changed.detail.contains("Previous snapshot"));
    }
}
