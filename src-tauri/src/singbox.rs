use crate::core_process::{resolve_binary, CoreProcess, Signals};
use serde_json::{json, Value};

const RUN_ARGS: &[&str] = &["run", "--disable-color", "-c"];

pub fn spawn(
    config: Value,
    session_id: u64,
    tun_name: &str,
    tun_mtu: u32,
    controller: &str,
    secret: &str,
    dns_port: u16,
    signals: Signals,
) -> Result<CoreProcess, String> {
    let binary = resolve_binary("sing-box.exe")?;
    if !binary.with_file_name("wintun.dll").is_file() {
        return Err("wintun.dll отсутствует рядом с sing-box.exe".into());
    }
    let config = configure_session(config, tun_name, tun_mtu, controller, secret, dns_port);
    CoreProcess::spawn(
        "sing-box",
        &binary,
        RUN_ARGS,
        &config.to_string(),
        session_id,
        move |line| {
            observe_line(line, &signals);
        },
    )
}

pub fn configure_session(
    mut config: Value,
    tun_name: &str,
    tun_mtu: u32,
    controller: &str,
    secret: &str,
    dns_port: u16,
) -> Value {
    config["inbounds"][0]["interface_name"] = json!(tun_name);
    config["inbounds"][0]["mtu"] = json!(tun_mtu);
    config["inbounds"].as_array_mut().unwrap().push(json!({
        "type": "direct",
        "tag": "session-dns",
        "listen": "127.0.0.1",
        "listen_port": dns_port,
        "network": "udp"
    }));
    config["route"]["rules"]
        .as_array_mut()
        .unwrap()
        .insert(0, json!({"inbound": "session-dns", "action": "hijack-dns"}));
    config["dns"]["rules"].as_array_mut().unwrap().insert(
        0,
        json!({"inbound": "session-dns", "server": "remote-dns", "disable_cache": true}),
    );
    config["experimental"]["clash_api"]["external_controller"] = json!(controller);
    config["experimental"]["clash_api"]["secret"] = json!(secret);

    config
}

pub fn observe_line(line: &str, signals: &Signals) {
    let mut state = signals.lock().unwrap();
    if line.contains("FATAL") {
        state.fatal = Some(line.chars().take(500).collect());
    } else if line
        .split_once(" sing-box started (")
        .is_some_and(|(level, _)| level.trim_end_matches("\x1b[0m").ends_with("INFO"))
    {
        state.ready = true;
    } else if line.contains("missing default interface") {
        if state.route != Some(false) {
            state.route_generation += 1;
            state.route = Some(false);
        }
    } else if line.contains("updated default interface") {
        state.route_generation += 1;
        state.route = Some(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::vless_url_to_singbox_config;
    use crate::routing::RoutingRules;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::Path;
    use std::time::{Duration, Instant};

    #[test]
    fn reads_the_start_signal_with_and_without_terminal_colors() {
        for line in [
            "+0300 2026-12-04 07:37:52 \x1b[36mINFO\x1b[0m sing-box started (0.86s)",
            "+0300 2026-12-04 07:37:52 INFO sing-box started (0.86s)",
        ] {
            let signals = Signals::default();
            observe_line(line, &signals);
            assert!(signals.lock().unwrap().ready);
        }
    }

    #[test]
    fn reads_the_start_signal_from_the_bundled_core() {
        let binary = Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries/sing-box.exe");
        let config = r#"{"log":{"level":"info","timestamp":true},"outbounds":[{"type":"direct","tag":"direct"}]}"#;
        let signals = Signals::default();
        let reader = signals.clone();
        let mut core = CoreProcess::spawn("sing-box", &binary, RUN_ARGS, config, 1, move |line| {
            observe_line(line, &reader);
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !signals.lock().unwrap().ready {
            core.check_running().unwrap();
            assert!(
                Instant::now() < deadline,
                "No readiness signal from the bundled sing-box"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        core.stop().unwrap();
    }

    fn client_hello(host: &str) -> Vec<u8> {
        let host_len = host.len() as u16;
        let mut extension = vec![0, 0];
        extension.extend((host_len + 5).to_be_bytes());
        extension.extend((host_len + 3).to_be_bytes());
        extension.push(0);
        extension.extend(host_len.to_be_bytes());
        extension.extend(host.as_bytes());
        let mut hello = vec![3, 3];
        hello.extend([0; 32]);
        hello.extend([0, 0, 2, 0xc0, 0x2f, 1, 0]);
        hello.extend((extension.len() as u16).to_be_bytes());
        hello.extend(extension);
        let mut handshake = vec![1, 0];
        handshake.extend((hello.len() as u16).to_be_bytes());
        handshake.extend(hello);
        let mut record = vec![22, 3, 1];
        record.extend((handshake.len() as u16).to_be_bytes());
        record.extend(handshake);
        record
    }

    fn route_delayed_tls(use_old_timeout: bool) -> &'static str {
        let dir = tempfile::tempdir().unwrap();
        let rules = RoutingRules {
            domains: vec!["aistudio.google.com".into()],
            ..RoutingRules::default()
        };
        let generated = vless_url_to_singbox_config(
            "vless://550e8400-e29b-41d4-a716-446655440000@203.0.113.1:443?type=tcp",
            Some(&rules),
            dir.path(),
        )
        .unwrap();
        let mut config: Value = serde_json::from_str(&generated).unwrap();
        if use_old_timeout {
            config["route"]["rules"][0]["timeout"] = json!("100ms");
        }

        let inbound = TcpListener::bind("127.0.0.1:0").unwrap();
        let inbound_addr = inbound.local_addr().unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let direct = TcpListener::bind("127.0.0.1:0").unwrap();
        proxy.set_nonblocking(true).unwrap();
        direct.set_nonblocking(true).unwrap();
        config["inbounds"] = json!([{
            "type": "socks", "listen": "127.0.0.1", "listen_port": inbound_addr.port()
        }]);
        config["outbounds"] = json!([
            {"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": proxy.local_addr().unwrap().port()},
            {"type": "socks", "tag": "direct", "server": "127.0.0.1", "server_port": direct.local_addr().unwrap().port()},
        ]);
        let binary = Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries/sing-box.exe");
        drop(inbound);
        let mut core = CoreProcess::spawn(
            "sing-box",
            &binary,
            RUN_ARGS,
            &config.to_string(),
            1,
            |_| {},
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut client = loop {
            if let Ok(client) = TcpStream::connect_timeout(&inbound_addr, Duration::from_millis(50))
            {
                break client;
            }
            core.check_running().unwrap();
            assert!(
                Instant::now() < deadline,
                "SOCKS test listener did not start"
            );
            std::thread::sleep(Duration::from_millis(25));
        };
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.write_all(&[5, 1, 0]).unwrap();
        let mut method = [0; 2];
        client.read_exact(&mut method).unwrap();
        assert_eq!(method, [5, 0]);
        // The destination is only used for route matching. Both outbounds connect to mocks.
        client.write_all(&[5, 1, 0, 1, 8, 8, 8, 8, 1, 187]).unwrap();
        std::thread::sleep(Duration::from_millis(220));
        client
            .write_all(&client_hello("aistudio.google.com"))
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            for (route, listener) in [("proxy", &proxy), ("direct", &direct)] {
                match listener.accept() {
                    Ok(_) => return route,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(error) => panic!("{route}: {error}"),
                }
            }
            core.check_running().unwrap();
            assert!(
                Instant::now() < deadline,
                "sing-box did not select either outbound"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    #[test]
    fn waits_for_delayed_https_name_before_routing() {
        assert_eq!(route_delayed_tls(true), "direct");
        assert_eq!(route_delayed_tls(false), "proxy");
    }
}
