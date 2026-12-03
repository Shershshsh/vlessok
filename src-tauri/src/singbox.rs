use crate::core_process::{resolve_binary, CoreProcess, Signals};
use serde_json::{json, Value};

pub fn spawn(
    config: Value,
    session_id: u64,
    tun_name: &str,
    controller: &str,
    secret: &str,
    dns_port: u16,
    signals: Signals,
) -> Result<CoreProcess, String> {
    let binary = resolve_binary("sing-box.exe")?;
    if !binary.with_file_name("wintun.dll").is_file() {
        return Err("wintun.dll отсутствует рядом с sing-box.exe".into());
    }
    let config = configure_session(config, tun_name, controller, secret, dns_port);
    CoreProcess::spawn(
        "sing-box",
        &binary,
        &["run", "-c"],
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
    controller: &str,
    secret: &str,
    dns_port: u16,
) -> Value {
    config["inbounds"][0]["interface_name"] = json!(tun_name);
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
    } else if line.contains("INFO sing-box started") {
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
