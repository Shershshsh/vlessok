use crate::core_process::{resolve_binary, CoreProcess, Signals};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const RUN_ARGS: &[&str] = &["run", "-c"];
const MAX_CONNECTION_EVENTS: usize = 250;
static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

pub type ConnectionLog = Arc<Mutex<VecDeque<Value>>>;

pub fn spawn(
    config: Value,
    session_id: u64,
    tun_name: &str,
    tun_mtu: u32,
    dns_port: u16,
    probe_domain: &str,
    signals: Signals,
    connections: ConnectionLog,
) -> Result<CoreProcess, String> {
    let binary = resolve_binary("xray.exe")?;
    for asset in ["wintun.dll", "geosite.dat", "geoip.dat"] {
        if !binary.with_file_name(asset).is_file() {
            return Err(format!("{asset} отсутствует рядом с xray.exe"));
        }
    }
    let config = configure_session(config, tun_name, tun_mtu, dns_port, probe_domain);
    CoreProcess::spawn(
        "Xray",
        &binary,
        RUN_ARGS,
        &config.to_string(),
        session_id,
        move |line| {
            observe_line(line, &signals, &connections);
        },
    )
}

pub fn configure_session(
    mut config: Value,
    tun_name: &str,
    tun_mtu: u32,
    dns_port: u16,
    probe_domain: &str,
) -> Value {
    config["inbounds"][0]["settings"]["name"] = json!(tun_name);
    config["inbounds"][0]["settings"]["mtu"] = json!(tun_mtu);
    config["inbounds"].as_array_mut().unwrap().push(json!({
        "tag": "session-dns",
        "listen": "127.0.0.1",
        "port": dns_port,
        "protocol": "dokodemo-door",
        "settings": {
            "address": "1.1.1.1",
            "port": 53,
            "network": "udp"
        }
    }));
    let probe_domains = vec![format!("full:{probe_domain}")];
    let dns_servers = config["dns"]["servers"].as_array_mut().unwrap();
    dns_servers.insert(
        0,
        json!({
            "tag": "dns-probe",
            "address": "https://1.1.1.1/dns-query",
            "domains": probe_domains,
            "disableCache": true,
            "skipFallback": true
        }),
    );
    dns_servers.insert(
        1,
        json!({
            "tag": "dns-probe-fallback",
            "address": "https://8.8.8.8/dns-query",
            "domains": [format!("full:{probe_domain}")],
            "disableCache": true,
            "skipFallback": true
        }),
    );
    let rules = config["routing"]["rules"].as_array_mut().unwrap();
    rules.insert(
        0,
        json!({
            "type": "field",
            "inboundTag": ["session-dns"],
            "outboundTag": "dns-out"
        }),
    );
    rules.insert(
        1,
        json!({
            "type": "field",
            "inboundTag": ["dns-probe", "dns-probe-fallback"],
            "outboundTag": "proxy"
        }),
    );
    config
}

pub fn observe_line(line: &str, signals: &Signals, connections: &ConnectionLog) {
    {
        let mut state = signals.lock().unwrap();
        if line.contains("Failed to start") || line.contains("FATAL") {
            state.fatal = Some(line.chars().take(500).collect());
            return;
        } else if line.contains("[Warning] core: Xray") && line.ends_with(" started") {
            state.ready = true;
            return;
        } else if line.contains("[tun] failed to update interface") {
            if state.route != Some(false) {
                state.route_generation += 1;
                state.route = Some(false);
            }
            return;
        } else if line.contains("[tun] update interface ") {
            state.route_generation += 1;
            state.route = Some(true);
            return;
        }
    }

    if let Some(event) = parse_access_event(line) {
        let mut log = connections.lock().unwrap();
        if log.len() >= MAX_CONNECTION_EVENTS {
            log.pop_front();
        }
        log.push_back(event);
    }
}

fn parse_access_event(line: &str) -> Option<Value> {
    let (_, after_accepted) = line.split_once(" accepted ")?;
    let (dest, after_bracket) = after_accepted.split_once(" [")?;
    let (detour, _) = after_bracket.split_once(']')?;
    if !detour.starts_with("tun-in") {
        return None;
    }

    let (rule, outbound) = if let Some((_, out)) = detour.split_once(" ==> ") {
        ("rule", out.trim())
    } else if let Some((_, out)) = detour.split_once(" -> ") {
        ("rule", out.trim())
    } else if let Some((_, out)) = detour.split_once(" >> ") {
        ("default", out.trim())
    } else {
        return None;
    };

    if outbound.is_empty() || outbound == "dns-out" {
        return None;
    }

    let (network, addr_port) = dest.trim().split_once(':')?;
    let (raw_host, port_str) = addr_port.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    if port == 53 {
        return None;
    }

    let clean_host = raw_host.trim_start_matches('[').trim_end_matches(']');
    let (host, destination_ip) = if clean_host.parse::<IpAddr>().is_ok() {
        ("", clean_host)
    } else {
        (clean_host, "")
    };

    let id = NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
    Some(json!({
        "id": format!("xray-{id}"),
        "start": chrono::Utc::now().to_rfc3339(),
        "upload": 0,
        "download": 0,
        "chains": [outbound],
        "rule": rule,
        "metadata": {
            "network": network,
            "host": host,
            "destinationIP": destination_ip,
            "destinationPort": port,
            "processPath": ""
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::path::Path;
    use std::time::{Duration, Instant};

    #[test]
    fn reads_start_and_route_signals() {
        let signals = Signals::default();
        let connections = ConnectionLog::default();

        observe_line(
            "2026/12/09 10:30:00.000 [Warning] core: Xray 26.11.9 started",
            &signals,
            &connections,
        );
        assert!(signals.lock().unwrap().ready);

        observe_line(
            "2026/12/09 10:30:05.000 [Info] [tun] failed to update interface",
            &signals,
            &connections,
        );
        {
            let s = signals.lock().unwrap();
            assert_eq!(s.route, Some(false));
            assert_eq!(s.route_generation, 1);
        }

        observe_line(
            "2026/12/09 10:30:08.000 [Info] [tun] update interface Ethernet 17",
            &signals,
            &connections,
        );
        {
            let s = signals.lock().unwrap();
            assert_eq!(s.route, Some(true));
            assert_eq!(s.route_generation, 2);
        }

        observe_line(
            "Failed to start: main: failed to load config",
            &signals,
            &connections,
        );
        assert!(signals.lock().unwrap().fatal.is_some());
    }

    #[test]
    fn parses_tun_access_log_for_monitor() {
        let signals = Signals::default();
        let connections = ConnectionLog::default();

        // DNS queries and dns-out must be filtered out
        observe_line(
            "2026/12/09 10:31:00.000 from 172.28.240.2:50000 accepted udp:172.28.240.2:53 [tun-in -> dns-out]",
            &signals,
            &connections,
        );
        assert!(connections.lock().unwrap().is_empty());

        // Matched rule -> proxy
        observe_line(
            "2026/12/09 10:31:01.000 from 172.28.240.2:50001 accepted tcp:youtube.com:443 [tun-in -> proxy]",
            &signals,
            &connections,
        );
        // Default IPv6 route -> direct
        observe_line(
            "2026/12/09 10:31:02.000 from 172.28.240.2:50002 accepted udp:[2606:4700:4700::1111]:443 [tun-in >> direct]",
            &signals,
            &connections,
        );

        let log = connections.lock().unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0]["chains"][0], "proxy");
        assert_eq!(log[0]["rule"], "rule");
        assert_eq!(log[0]["metadata"]["network"], "tcp");
        assert_eq!(log[0]["metadata"]["host"], "youtube.com");
        assert_eq!(log[0]["metadata"]["destinationIP"], "");
        assert_eq!(log[0]["metadata"]["destinationPort"], 443);

        assert_eq!(log[1]["chains"][0], "direct");
        assert_eq!(log[1]["rule"], "default");
        assert_eq!(log[1]["metadata"]["network"], "udp");
        assert_eq!(log[1]["metadata"]["host"], "");
        assert_eq!(log[1]["metadata"]["destinationIP"], "2606:4700:4700::1111");
        assert_eq!(log[1]["metadata"]["destinationPort"], 443);
    }

    #[test]
    fn reads_start_signal_from_bundled_xray() {
        let binary = Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries/xray.exe");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let config = json!({
            "log": { "loglevel": "warning" },
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": { "auth": "noauth" }
            }],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        })
        .to_string();

        let signals = Signals::default();
        let connections = ConnectionLog::default();
        let reader_signals = signals.clone();
        let reader_conns = connections.clone();
        let mut core = CoreProcess::spawn("Xray", &binary, RUN_ARGS, &config, 1, move |line| {
            observe_line(line, &reader_signals, &reader_conns);
        })
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while !signals.lock().unwrap().ready {
            core.check_running().unwrap();
            assert!(
                Instant::now() < deadline,
                "No readiness signal from the bundled Xray"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        core.stop().unwrap();
    }
}
