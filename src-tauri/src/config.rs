// ============================================================
// config.rs — Парсер URL (VLESS, Hysteria 1/2, XHTTP) → Конфиги
// ============================================================
// Поддерживаемые схемы:
//   - vless://... (Reality TCP/RAW/gRPC и XHTTP/SplitHTTP — нативный Xray TUN)
//   - vless://... (TLS/plain TCP, WS, gRPC без Reality — нативный sing-box TUN)
//   - hysteria2://... / hy2://... (нативный sing-box TUN)
//   - hysteria://... (нативный sing-box TUN)
// ============================================================

use serde_json::{json, Value};
use url::Url;
use crate::routing::{RoutingMode, RoutingRules};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

/// Результат парсинга конфигурации
#[derive(Debug, Clone, PartialEq)]
pub enum ProxyConfig {
    /// Нативный запуск sing-box с собственным TUN
    SingBox(String),
    /// Нативный запуск Xray-core с собственным TUN (без прослойки sing-box)
    Xray(String),
}

/// Декодирование percent-encoding (URL-decode) без внешних зависимостей
fn percent_decode(input: &str) -> Result<String, String> {
    let mut bytes = Vec::new();
    let mut chars = input.bytes();
    while let Some(b) = chars.next() {
        if b == b'%' {
            let digits = [chars.next().unwrap_or_default(), chars.next().unwrap_or_default()];
            let byte = std::str::from_utf8(&digits).ok().and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .filter(|_| digits.iter().all(u8::is_ascii_hexdigit))
                .ok_or("Недопустимая percent-encoding последовательность в учётных данных")?;
            bytes.push(byte);
        } else {
            bytes.push(b);
        }
    }
    String::from_utf8(bytes).map_err(|_| "Учётные данные должны быть в UTF-8".into())
}

/// Returns the first port (for URL parsing) and the validated sing-box ranges.
fn parse_port_ranges(spec: &str) -> Result<(u16, Vec<String>), String> {
    let parse_port = |input: &str| input.trim().parse::<u16>().ok().filter(|port| *port > 0)
        .ok_or("Недопустимый порт Hysteria 2");
    let mut first = None;
    let mut ranges = Vec::new();
    for item in spec.split(',') {
        let (start, end) = item.split_once('-').or_else(|| item.split_once(':')).unwrap_or((item, item));
        let start = parse_port(start)?;
        let end = parse_port(end)?;
        if end < start {
            return Err("Начальный порт Hysteria 2 превышает конечный".into());
        }
        first.get_or_insert(start);
        ranges.push(format!("{start}:{end}"));
    }
    Ok((first.ok_or("Нет портов Hysteria 2")?, ranges))
}

/// Нормализует URL с Hysteria 2 port hopping (например, `hy2://pass@host:20000-30000?...`),
/// чтобы `Url::parse` не падал на диапазоне портов. Возвращает (нормализованный_URL, диапазоны_singbox).
pub fn normalize_port_hopping_url(raw_url: &str) -> Result<(String, Vec<String>), String> {
    let Some(scheme_pos) = raw_url.find("://") else {
        return Ok((raw_url.to_string(), Vec::new()));
    };
    if !matches!(raw_url[..scheme_pos].to_ascii_lowercase().as_str(), "hy2" | "hysteria2") {
        return Ok((raw_url.to_string(), Vec::new()));
    }
    let after_scheme_idx = scheme_pos + 3;
    let after_scheme = &raw_url[after_scheme_idx..];

    let auth_len = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_len];

    let host_offset = authority.rfind('@').map(|i| i + 1).unwrap_or(0);
    let host_port = &authority[host_offset..];

    let colon_in_host_port = if host_port.starts_with('[') {
        host_port.find("]:").map(|i| i + 1)
    } else {
        host_port.find(':')
    };

    let Some(colon_rel) = colon_in_host_port else {
        return Ok((raw_url.to_string(), Vec::new()));
    };

    let port_start = after_scheme_idx + host_offset + colon_rel + 1;
    let port_end = after_scheme_idx + auth_len;
    let port_part = &raw_url[port_start..port_end];

    if !port_part.contains('-') && !port_part.contains(',') {
        return Ok((raw_url.to_string(), Vec::new()));
    }

    let (first, ranges) = parse_port_ranges(port_part)?;
    let normalized = format!("{}{}{}", &raw_url[..port_start], first, &raw_url[port_end..]);
    Ok((normalized, ranges))
}

fn is_private_or_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || ((v6.segments()[0] & 0xfe00) == 0xfc00)
            }
        };
    }
    false
}

fn parse_alpn(params: &HashMap<String, String>) -> Option<Vec<String>> {
    let raw = params.get("alpn")?;
    let list: Vec<String> = raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if list.is_empty() { None } else { Some(list) }
}

pub(crate) struct ParsedProfile {
    server: String,
    outbound: Value,
    pub(crate) uses_xray: bool,
}

pub(crate) fn parse_profile(url: &str) -> Result<ParsedProfile, String> {
    let (normalized, ports) = normalize_port_hopping_url(url.trim())?;
    let parsed = Url::parse(&normalized).map_err(|e| format!("Не удалось разобрать URL: {e}"))?;
    let server = parsed.host_str().ok_or("Адрес сервера не найден в URL")?
        .trim_start_matches('[').trim_end_matches(']').to_owned();
    if parsed.port() == Some(0) {
        return Err("Порт должен быть в диапазоне 1–65535".into());
    }
    let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    let (outbound, uses_xray) = match parsed.scheme() {
        "vless" => parse_vless(&parsed, &server, &params)?,
        "hy2" | "hysteria2" => (parse_hysteria2(&parsed, &server, &params, &ports)?, false),
        "hysteria" => (parse_hysteria1(&parsed, &server, &params)?, false),
        other => return Err(format!("Неподдерживаемая схема URL: {other}")),
    };
    Ok(ParsedProfile { server, outbound, uses_xray })
}

pub fn validate_profile(url: &str) -> Result<(), String> {
    parse_profile(url).map(|_| ())
}

pub fn parse_proxy_url(
    url_str: &str,
    routing_rules: Option<&RoutingRules>,
    app_data_dir: &Path,
) -> Result<ProxyConfig, String> {
    build_proxy_config(parse_profile(url_str)?, routing_rules, app_data_dir)
}

pub(crate) fn build_proxy_config(
    profile: ParsedProfile,
    routing_rules: Option<&RoutingRules>,
    app_data_dir: &Path,
) -> Result<ProxyConfig, String> {
    if profile.uses_xray {
        let xray_config =
            build_xray_config(profile.outbound, &profile.server, routing_rules, app_data_dir)?;
        Ok(ProxyConfig::Xray(xray_config))
    } else {
        let singbox_config =
            build_singbox_config(profile.outbound, &profile.server, routing_rules, app_data_dir)?;
        Ok(ProxyConfig::SingBox(singbox_config))
    }
}

/// Для обратной совместимости со старыми вызовами и тестами sing-box
#[allow(dead_code)]
pub fn vless_url_to_singbox_config(
    url_str: &str,
    routing_rules: Option<&RoutingRules>,
    app_data_dir: &Path,
) -> Result<String, String> {
    match parse_proxy_url(url_str, routing_rules, app_data_dir)? {
        ProxyConfig::SingBox(cfg) => Ok(cfg),
        ProxyConfig::Xray(_) => Err("Профиль использует нативный Xray TUN, а не sing-box".into()),
    }
}

fn parse_vless(
    parsed: &Url,
    server: &str,
    params: &HashMap<String, String>,
) -> Result<(Value, bool), String> {
    let uuid = parsed.username();
    validate_uuid(uuid)?;
    let port = parsed.port().ok_or("Порт не найден в URL (ожидается vless://UUID@host:PORT)")?;

    let net_type = params.get("type").map(|s| s.to_lowercase()).unwrap_or_default();
    let security = params
        .get("security")
        .map(|s| s.to_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".to_string());

    if vless_uses_xray(&net_type, &security, params)? {
        let outbound = build_xray_vless_outbound(uuid, server, port, &net_type, &security, params)?;
        return Ok((outbound, true));
    }

    // --- Остальные VLESS-варианты (TLS/plain TCP, WS, gRPC без Reality — нативно в sing-box) ---
    let sni = params.get("sni").filter(|s| !s.is_empty()).cloned().unwrap_or_default();
    let public_key = params.get("pbk").filter(|s| !s.is_empty())
        .or_else(|| params.get("password")).cloned().unwrap_or_default();
    let short_id = params.get("sid").cloned().unwrap_or_default();
    let fingerprint = params
        .get("fp")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "chrome".to_string());
    let flow = params.get("flow").filter(|s| !s.is_empty()).cloned();

    let security_str = security.as_str();
    let tls_block = if security_str == "none" {
        json!({ "enabled": false })
    } else {
        let mut t = json!({
            "enabled": true,
            "server_name": sni,
            "utls": {
                "enabled": true,
                "fingerprint": fingerprint
            }
        });
        if security_str == "reality" {
            t["reality"] = json!({
                "enabled": true,
                "public_key": public_key,
                "short_id": short_id
            });
        } else {
            let insecure = params
                .get("insecure")
                .or_else(|| params.get("allowInsecure"))
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if insecure {
                t["insecure"] = json!(true);
            }
        }
        if let Some(alpn) = parse_alpn(params) {
            t["alpn"] = json!(alpn);
        }
        t
    };

    let mut vless_outbound = json!({
        "type": "vless",
        "tag": "proxy",
        "server": server,
        "server_port": port,
        "uuid": uuid,
        "tls": tls_block
    });

    if let Some(flow_value) = flow {
        vless_outbound["flow"] = json!(flow_value);
    }

    // Поддержка WebSocket / gRPC транспортов в sing-box
    if net_type == "ws" {
        let path = params.get("path").cloned().unwrap_or_else(|| "/".to_string());
        let host_header = params.get("host").cloned().unwrap_or_default();
        let mut ws_obj = json!({
            "type": "ws",
            "path": path
        });
        if !host_header.is_empty() {
            ws_obj["headers"] = json!({ "Host": host_header });
        }
        vless_outbound["transport"] = ws_obj;
    } else if net_type == "grpc" {
        let service_name = params.get("serviceName").or_else(|| params.get("path")).cloned().unwrap_or_default();
        vless_outbound["transport"] = json!({
            "type": "grpc",
            "service_name": service_name
        });
    }

    Ok((vless_outbound, false))
}

fn vless_uses_xray(transport: &str, security: &str, params: &HashMap<String, String>) -> Result<bool, String> {
    if !matches!(security, "none" | "tls" | "reality") {
        return Err(format!("VLESS: неподдерживаемый параметр security={security}"));
    }
    if security == "reality" &&
        params.get("pbk").filter(|key| !key.is_empty())
            .or_else(|| params.get("password").filter(|key| !key.is_empty())).is_none() {
        return Err("VLESS Reality: требуется параметр pbk".into());
    }
    match (transport, security) {
        ("xhttp" | "splithttp", _) | ("" | "tcp" | "raw" | "grpc", "reality") => Ok(true),
        ("" | "tcp" | "raw" | "grpc" | "ws", _) => Ok(false),
        _ => Err(format!("VLESS: неподдерживаемый транспорт type={transport}")),
    }
}

fn server_cidr_info(server: &str) -> (String, String, bool) {
    let clean_server = server.trim_start_matches('[').trim_end_matches(']');
    let server_cidr = match clean_server.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => format!("{v4}/32"),
        Ok(std::net::IpAddr::V6(v6)) => format!("{v6}/128"),
        Err(_) => String::new(),
    };
    let is_ip = !server_cidr.is_empty();
    (clean_server.to_owned(), server_cidr, is_ip)
}

/// Генерация outbound для Xray-core (VLESS Reality TCP/gRPC и XHTTP / SplitHTTP)
fn build_xray_vless_outbound(
    uuid: &str,
    server: &str,
    port: u16,
    net_type: &str,
    security: &str,
    params: &HashMap<String, String>,
) -> Result<Value, String> {
    let sni = params.get("sni").filter(|s| !s.is_empty()).cloned().unwrap_or_default();
    let fingerprint = params
        .get("fp")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "chrome".to_string());

    let is_xhttp = net_type == "xhttp" || net_type == "splithttp";

    if is_xhttp && security == "none" && !is_private_or_loopback(server) {
        return Err("XHTTP без TLS или Reality запрещён в Xray для публичных серверов. Укажите security=tls или security=reality.".to_string());
    }

    let mut stream_settings = if is_xhttp {
        let path = params.get("path").cloned().unwrap_or_else(|| "/".to_string());
        let mode = params.get("mode").cloned().unwrap_or_else(|| "auto".to_string());
        let host_header = params.get("host").cloned().unwrap_or_else(|| sni.clone());

        let mut xhttp_settings = json!({
            "path": path,
            "host": host_header,
            "mode": mode
        });

        if let Some(extra_str) = params.get("extra").filter(|s| !s.is_empty()) {
            let extra_val: serde_json::Value = serde_json::from_str(extra_str)
                .map_err(|e| format!("Некорректный JSON в параметре extra: {}", e))?;
            if !extra_val.is_object() {
                return Err("Некорректный JSON в параметре extra: ожидается JSON-объект".to_string());
            }
            xhttp_settings["extra"] = extra_val;
        }

        json!({
            "network": "xhttp",
            "security": security,
            "xhttpSettings": xhttp_settings
        })
    } else if net_type == "grpc" {
        let service_name = params
            .get("serviceName")
            .filter(|s| !s.is_empty())
            .or_else(|| params.get("path").filter(|s| !s.is_empty()))
            .cloned()
            .unwrap_or_default();
        let mut grpc_settings = json!({
            "serviceName": service_name
        });
        if params.get("mode").map(|m| m.eq_ignore_ascii_case("multi")).unwrap_or(false) {
            grpc_settings["multiMode"] = json!(true);
        }
        if let Some(authority) = params.get("authority").filter(|s| !s.is_empty()) {
            grpc_settings["authority"] = json!(authority);
        }

        json!({
            "network": "grpc",
            "security": security,
            "grpcSettings": grpc_settings
        })
    } else {
        json!({
            "network": "tcp",
            "security": security
        })
    };

    if security == "reality" {
        let pbk = params
            .get("pbk")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if pbk.is_empty() {
            return Err("Для security=reality требуется параметр pbk (publicKey)".to_string());
        }
        let sid = params
            .get("sid")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let spx = params.get("spx").cloned().unwrap_or_default();
        let pqv = params
            .get("pqv")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        let mut reality_obj = json!({
            "show": false,
            "publicKey": pbk,
            "shortId": sid,
            "serverName": sni,
            "fingerprint": fingerprint
        });
        if !spx.is_empty() {
            reality_obj["spiderX"] = json!(spx);
        }
        if !pqv.is_empty() {
            reality_obj["mldsa65Verify"] = json!(pqv);
        }
        stream_settings["realitySettings"] = reality_obj;
    } else if security == "tls" {
        let insecure = params
            .get("insecure")
            .or_else(|| params.get("allowInsecure"))
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let pin = params
            .get("pcs")
            .or_else(|| params.get("pinSHA256"))
            .filter(|p| !p.is_empty());

        if insecure && pin.is_none() {
            return Err("XHTTP: Xray 26+ больше не поддерживает insecure=1 для TLS. Укажите pcs=<SHA256 сертификата в hex> или используйте валидный сертификат.".to_string());
        }

        let mut tls_settings = json!({
            "serverName": sni,
            "fingerprint": fingerprint
        });
        if let Some(p) = pin {
            tls_settings["pinnedPeerCertSha256"] = json!(p);
        }
        if let Some(alpn) = parse_alpn(params) {
            tls_settings["alpn"] = json!(alpn);
        }
        stream_settings["tlsSettings"] = tls_settings;
    }

    let encryption = params
        .get("encryption")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "none".to_string());

    let mut user_obj = json!({
        "id": uuid,
        "encryption": encryption
    });
    if matches!(net_type, "" | "tcp" | "raw") {
        if let Some(flow) = params.get("flow").filter(|s| !s.is_empty()) {
            user_obj["flow"] = json!(flow);
        }
    }

    let (_, _, is_ip) = server_cidr_info(server);
    if !is_ip {
        stream_settings["sockopt"] = json!({ "domainStrategy": "UseIPv4" });
    }

    Ok(json!({
        "tag": "proxy",
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": server,
                    "port": port,
                    "users": [user_obj]
                }
            ]
        },
        "streamSettings": stream_settings
    }))
}

/// Генератор полного нативного TUN-конфига Xray-core (TUN, DNS, маршрутизация)
fn build_xray_config(
    proxy_outbound: Value,
    server: &str,
    routing_rules: Option<&RoutingRules>,
    app_data_dir: &Path,
) -> Result<String, String> {
    let (clean_server, server_cidr, is_ip) = server_cidr_info(server);

    let mut local_domains = Vec::new();
    if !is_ip {
        local_domains.push(json!(format!("full:{clean_server}")));
    }

    let mut route_rules = vec![
        json!({ "type": "field", "inboundTag": ["dns-remote", "dns-remote-fallback"], "outboundTag": "proxy" }),
    ];
    if !local_domains.is_empty() {
        route_rules.push(json!({ "type": "field", "inboundTag": ["dns-local", "dns-local-fallback"], "outboundTag": "direct" }));
    }
    route_rules.extend([
        json!({ "type": "field", "inboundTag": ["tun-in"], "port": "53", "outboundTag": "dns-out" }),
        // Отправляем multicast/broadcast напрямую до process-правил (включая self/),
        // чтобы не гнать SSDP/mDNS/LLMNR в туннель и не вызывать лишний поиск процесса.
        json!({
            "type": "field",
            "ip": ["224.0.0.0/4", "255.255.255.255/32", "ff00::/8"],
            "outboundTag": "direct"
        }),
        json!({ "type": "field", "process": ["self/"], "outboundTag": "direct" }),
    ]);

    if is_ip {
        route_rules.push(json!({
            "type": "field",
            "ip": [server_cidr],
            "outboundTag": "direct"
        }));
    } else {
        route_rules.push(json!({
            "type": "field",
            "domain": [format!("full:{clean_server}")],
            "outboundTag": "direct"
        }));
    }

    route_rules.push(json!({
        "type": "field",
        "ip": [
            "10.0.0.0/8",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "fc00::/7",
            "fe80::/10",
            "::1/128"
        ],
        "outboundTag": "direct"
    }));

    // Закрываем обход системного DNS через известные DoT/DoQ/DoH-резолверы (только для tun-in).
    route_rules.extend([
        json!({
            "type": "field",
            "inboundTag": ["tun-in"],
            "network": "tcp,udp",
            "port": "853",
            "outboundTag": "proxy"
        }),
        json!({
            "type": "field",
            "inboundTag": ["tun-in"],
            "network": "tcp,udp",
            "port": "443",
            "domain": [
                "domain:cloudflare-dns.com",
                "full:dns.google",
                "full:dns.quad9.net",
                "full:one.one.one.one"
            ],
            "outboundTag": "proxy"
        }),
        json!({
            "type": "field",
            "inboundTag": ["tun-in"],
            "network": "tcp,udp",
            "port": "443",
            "ip": [
                "1.1.1.1/32",
                "1.0.0.1/32",
                "8.8.8.8/32",
                "8.8.4.4/32",
                "9.9.9.9/32",
                "149.112.112.112/32"
            ],
            "outboundTag": "proxy"
        }),
    ]);

    let rule_mode_rules = routing_rules.filter(|r| r.routing_mode == RoutingMode::Rule);
    if let Some(rules) = rule_mode_rules {
        let mut proxy_processes = Vec::new();
        for process in &rules.processes {
            if !proxy_processes.contains(process) {
                proxy_processes.push(process.clone());
            }
        }
        if rules.geo_rules.iter().any(|r| r == "telegram_combo") {
            for process in ["telegram.exe", "Telegram.exe", "tg.exe", "tdata.exe"] {
                let p = process.to_string();
                if !proxy_processes.contains(&p) {
                    proxy_processes.push(p);
                }
            }
        }
        if rules.geo_rules.iter().any(|r| r == "discord_combo") {
            for process in ["discord.exe", "Discord.exe", "Update.exe"] {
                let p = process.to_string();
                if !proxy_processes.contains(&p) {
                    proxy_processes.push(p);
                }
            }
        }
        if !proxy_processes.is_empty() {
            route_rules.push(json!({
                "type": "field",
                "process": proxy_processes,
                "outboundTag": "proxy"
            }));
        }
        // Явные пользовательские домены всегда приоритетнее встроенных direct-исключений.
        if !rules.domains.is_empty() {
            let domains: Vec<String> = rules
                .domains
                .iter()
                .map(|domain| format!("domain:{domain}"))
                .collect();
            route_rules.push(json!({
                "type": "field",
                "domain": domains,
                "outboundTag": "proxy"
            }));
        }
    }

    route_rules.push(json!({
        "type": "field",
        "domain": ["yandex", "metrika", "yastatic"],
        "outboundTag": "direct"
    }));
    route_rules.push(json!({
        "type": "field",
        "domain": ["geosite:category-ads-all"],
        "outboundTag": "block"
    }));

    let outside_domains: Vec<String> =
        crate::russia_pack::load_domains(&app_data_dir.join("outside.json"))
            .into_iter()
            .map(|domain| format!("domain:{domain}"))
            .collect();

    let final_outbound = if let Some(rules) = rule_mode_rules {
        let mut inside_domains = BTreeSet::new();
        let mut geo_domains = BTreeSet::new();
        let mut geo_ips = BTreeSet::new();
        for rule in &rules.geo_rules {
            match rule.as_str() {
                "russia_pack" => {
                    for domain in crate::russia_pack::load_domains(&app_data_dir.join("inside.json"))
                    {
                        inside_domains.insert(format!("domain:{domain}"));
                    }
                }
                "telegram_combo" => {
                    geo_domains.insert("geosite:telegram".to_string());
                }
                "discord_combo" => {
                    geo_domains.insert("geosite:discord".to_string());
                }
                other => {
                    let _ = crate::rule_sets::GeoList::from_rule(other)?;
                    if other.starts_with("geosite:") {
                        geo_domains.insert(other.to_string());
                    } else if other.starts_with("geoip:") {
                        geo_ips.insert(other.to_string());
                    }
                }
            }
        }
        // Активный inside.json ставим выше outside.json, чтобы разрешить пересечения (например, showip.net).
        if !inside_domains.is_empty() {
            route_rules.push(json!({
                "type": "field",
                "domain": inside_domains.into_iter().collect::<Vec<_>>(),
                "outboundTag": "proxy"
            }));
        }
        if !outside_domains.is_empty() {
            route_rules.push(json!({
                "type": "field",
                "domain": outside_domains,
                "outboundTag": "direct"
            }));
        }
        if !geo_domains.is_empty() {
            route_rules.push(json!({
                "type": "field",
                "domain": geo_domains.into_iter().collect::<Vec<_>>(),
                "outboundTag": "proxy"
            }));
        }
        if !geo_ips.is_empty() {
            route_rules.push(json!({
                "type": "field",
                "ip": geo_ips.into_iter().collect::<Vec<_>>(),
                "outboundTag": "proxy"
            }));
        }
        "direct"
    } else {
        if !outside_domains.is_empty() {
            route_rules.push(json!({
                "type": "field",
                "domain": outside_domains,
                "outboundTag": "direct"
            }));
        }
        "proxy"
    };

    route_rules.push(json!({
        "type": "field",
        "network": "tcp,udp",
        "outboundTag": final_outbound
    }));

    let mut dns_servers = Vec::new();
    if !local_domains.is_empty() {
        dns_servers.push(json!({
            "tag": "dns-local",
            "address": "1.1.1.1",
            "domains": local_domains.clone(),
            "skipFallback": true
        }));
        dns_servers.push(json!({
            "tag": "dns-local-fallback",
            "address": "8.8.8.8",
            "domains": local_domains,
            "skipFallback": true
        }));
    }
    dns_servers.push(json!({
        "tag": "dns-remote",
        "address": "https://1.1.1.1/dns-query"
    }));
    dns_servers.push(json!({
        "tag": "dns-remote-fallback",
        "address": "https://8.8.8.8/dns-query"
    }));

    let xray_json = json!({
        "log": {
            "loglevel": "info"
        },
        "inbounds": [
            {
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "name": "vlessok-tun",
                    "desc": "vlessok Tunnel",
                    "mtu": crate::network::DEFAULT_TUN_MTU,
                    "gateway": ["172.28.240.1/30"],
                    "dns": ["172.28.240.2"],
                    "autoSystemRoutingTable": ["0.0.0.0/0"],
                    "autoOutboundsInterface": "auto",
                    "autoSystemWfpBlockLeak": ["dns", "misconfigtun"]
                },
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"],
                    "routeOnly": true
                }
            }
        ],
        "dns": {
            "queryStrategy": "UseIPv4",
            "servers": dns_servers
        },
        "outbounds": [
            proxy_outbound,
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "domainStrategy": "AsIs"
                }
            },
            {
                "tag": "block",
                "protocol": "blackhole"
            },
            {
                "tag": "dns-out",
                "protocol": "dns",
                "settings": {
                    "rules": [
                        {
                            "domain": ["domain:local"],
                            "action": "return",
                            "rCode": 3
                        }
                    ]
                }
            }
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": route_rules
        }
    });

    serde_json::to_string_pretty(&xray_json)
        .map_err(|e| format!("Ошибка сериализации конфига Xray: {}", e))
}

fn parse_hysteria2(
    parsed: &Url,
    server: &str,
    params: &HashMap<String, String>,
    url_port_ranges: &[String],
) -> Result<Value, String> {
    let port = parsed.port().unwrap_or(443);
    let username = percent_decode(parsed.username())?;
    let password = if let Some(password) = parsed.password() {
        format!("{username}:{}", percent_decode(password)?)
    } else if !username.is_empty() {
        username
    } else {
        params.get("password").or_else(|| params.get("auth")).filter(|p| !p.is_empty())
            .cloned().ok_or("Пароль не найден в URL Hysteria 2")?
    };

    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .cloned()
        .unwrap_or_else(|| server.to_owned());

    let insecure = params
        .get("insecure")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
        || params
            .get("allowInsecure")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

    if params.keys().any(|key| key.eq_ignore_ascii_case("pinSHA256") || key.eq_ignore_ascii_case("pin_sha256")) {
        return Err("Hysteria 2: pinSHA256 закрепляет сертификат, этот формат pin в sing-box 1.13.21 не поддерживается".into());
    }

    let mut tls_obj = json!({
        "enabled": true,
        "server_name": sni,
        "insecure": insecure
    });
    if let Some(alpn) = parse_alpn(params) {
        tls_obj["alpn"] = json!(alpn);
    }

    let mut hy2_outbound = json!({
        "type": "hysteria2",
        "tag": "proxy",
        "server": server,
        "server_port": port,
        "password": password,
        "tls": tls_obj
    });

    // Port hopping: диапазон портов из authority (host:20000-30000) или из query ?mport=... / ?ports=...
    let mut effective_ranges = url_port_ranges.to_vec();
    if effective_ranges.is_empty() {
        if let Some(mport) = params.get("mport").or_else(|| params.get("ports")) {
            let (_, parsed_ranges) = parse_port_ranges(mport)?;
            effective_ranges = parsed_ranges;
        }
    }
    if !effective_ranges.is_empty() {
        if let Some(obj) = hy2_outbound.as_object_mut() {
            obj.remove("server_port");
        }
        hy2_outbound["server_ports"] = json!(effective_ranges);
    }

    // Обфускация (Salamander)
    let obfs = params.get("obfs").cloned();
    let obfs_password = params
        .get("obfs-password")
        .or_else(|| params.get("obfs_password"))
        .cloned();

    if let Some(obfs_type) = obfs {
        if !obfs_type.is_empty() {
            let mut obfs_obj = json!({ "type": obfs_type });
            if let Some(obfs_pw) = obfs_password {
                obfs_obj["password"] = json!(obfs_pw);
            }
            hy2_outbound["obfs"] = obfs_obj;
        }
    }

    // Скорости передачи
    if let Some(up) = params.get("upmbps").or_else(|| params.get("up_mbps")).and_then(|v| v.parse::<u32>().ok()) {
        hy2_outbound["up_mbps"] = json!(up);
    }
    if let Some(down) = params.get("downmbps").or_else(|| params.get("down_mbps")).and_then(|v| v.parse::<u32>().ok()) {
        hy2_outbound["down_mbps"] = json!(down);
    }

    Ok(hy2_outbound)
}

/// Парсинг Hysteria 1 (hysteria://)
fn parse_hysteria1(parsed: &Url, server: &str, params: &HashMap<String, String>) -> Result<Value, String> {
    let port = parsed.port().unwrap_or(443);
    let auth_str = if !parsed.username().is_empty() {
        percent_decode(parsed.username())?
    } else {
        params.get("auth").cloned().unwrap_or_default()
    };

    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .cloned()
        .unwrap_or_else(|| server.to_owned());

    let insecure = params
        .get("insecure")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
        || params
            .get("allowInsecure")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

    let up_mbps = params
        .get("upmbps")
        .or_else(|| params.get("up_mbps"))
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(100);

    let down_mbps = params
        .get("downmbps")
        .or_else(|| params.get("down_mbps"))
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(100);

    let mut hy1_outbound = json!({
        "type": "hysteria",
        "tag": "proxy",
        "server": server,
        "server_port": port,
        "auth_str": auth_str,
        "up_mbps": up_mbps,
        "down_mbps": down_mbps,
        "tls": {
            "enabled": true,
            "server_name": sni,
            "insecure": insecure
        }
    });

    if let Some(obfs) = params.get("obfs").filter(|s| !s.is_empty()) {
        hy1_outbound["obfs"] = json!(obfs);
    }

    Ok(hy1_outbound)
}

/// Единый генератор полного конфига sing-box (TUN, DNS, Маршрутизация, Монитор)
fn build_singbox_config(
    proxy_outbound: serde_json::Value,
    server: &str,
    routing_rules: Option<&RoutingRules>,
    app_data_dir: &Path,
) -> Result<String, String> {
    let (_, server_cidr, is_ip) = server_cidr_info(server);

    let mut proxy_outbound = proxy_outbound;
    if !is_ip {
        proxy_outbound["domain_resolver"] = json!("local-dns");
    }

    let direct_outbound = json!({
        "type": "direct",
        "tag": "direct",
        "domain_resolver": "local-dns"
    });

    let mut config = json!({
        "log": {
            "disabled": false,
            "level": "info",
            "timestamp": true
        },
        "experimental": {
            "cache_file": {
                "enabled": true,
                "path": app_data_dir.join("cache.db").to_string_lossy().replace('\\', "/"),
                "store_rdrc": true
            },
            "clash_api": {
                "default_mode": "rule"
            }
        },
        "outbounds": [
            proxy_outbound,
            direct_outbound
        ]
    });

    let tun_inbound = if is_ip {
        json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "vlessok-tun",
            "address": ["172.28.240.1/30"],
            "auto_route": true,
            "strict_route": true,
            "stack": "system",
            "endpoint_independent_nat": false,
            "mtu": crate::network::DEFAULT_TUN_MTU,
            "route_exclude_address": [server_cidr]
        })
    } else {
        json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "vlessok-tun",
            "address": ["172.28.240.1/30"],
            "auto_route": true,
            "strict_route": true,
            "stack": "system",
            "endpoint_independent_nat": false,
            "mtu": crate::network::DEFAULT_TUN_MTU
        })
    };
    config["inbounds"] = json!([tun_inbound]);

    config["dns"] = json!({
        "servers": [
            {
                "type": "https",
                "tag": "remote-dns",
                "server": "1.1.1.1",
                "domain_resolver": "local-dns",
                "detour": "proxy"
            },
            {
                "type": "udp",
                "tag": "local-dns",
                "server": "1.1.1.1",
                "detour": "direct"
            }
        ],
        "rules": [
            { "process_name": ["sing-box.exe", "xray.exe"], "server": "local-dns" },
            { "domain_suffix": ["local"], "action": "predefined", "rcode": "NXDOMAIN" }
        ],
        "final": "remote-dns",
        "strategy": "ipv4_only"
    });

    if !is_ip {
        if let Some(rules_array) = config["dns"]["rules"].as_array_mut() {
            rules_array.insert(0, json!({
                "domain": [server],
                "server": "local-dns"
            }));
        }
    }

    let rule_mode = routing_rules.is_some_and(|rules| rules.routing_mode == RoutingMode::Rule);
    let mut sniff = json!({ "action": "sniff", "sniffer": ["http", "tls", "quic"], "timeout": "100ms" });
    let mut route_rules = Vec::new();
    if rule_mode {
        // A browser can send its TLS ClientHello after the short sniff timeout.
        // In split tunneling that connection would otherwise fall back to direct.
        let mut https_sniff = sniff.clone();
        https_sniff["port"] = json!([443]);
        https_sniff["timeout"] = json!("500ms");
        route_rules.push(https_sniff);
        sniff["port"] = json!([443]);
        sniff["invert"] = json!(true);
    }
    route_rules.extend([
        sniff,
        // Защита от петли до hijack-dns: DNS и трафик самих sing-box и xray всегда идут напрямую
        json!({ "process_name": ["sing-box.exe", "xray.exe"], "outbound": "direct" }),
        json!({ "port": [53], "action": "hijack-dns" }),
    ]);

    // Явный bypass для сервера прокси
    if is_ip {
        route_rules.push(json!({
            "ip_cidr": [server_cidr],
            "outbound": "direct"
        }));
    } else {
        route_rules.push(json!({
            "domain": [server],
            "outbound": "direct"
        }));
    }

    // Приватные, multicast и broadcast адреса идут через direct (до правил по процессам)
    route_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
    route_rules.push(json!({
        "ip_cidr": ["224.0.0.0/4", "255.255.255.255/32", "ff00::/8"],
        "outbound": "direct"
    }));

    // Закрываем обход системного DNS через известные DoT/DoQ/DoH-резолверы (только для tun-in).
    route_rules.extend([
        json!({
            "inbound": ["tun-in"],
            "port": [853],
            "outbound": "proxy"
        }),
        json!({
            "inbound": ["tun-in"],
            "port": [443],
            "domain_suffix": ["cloudflare-dns.com"],
            "domain": ["dns.google", "dns.quad9.net", "one.one.one.one"],
            "outbound": "proxy"
        }),
        json!({
            "inbound": ["tun-in"],
            "port": [443],
            "ip_cidr": [
                "1.1.1.1/32",
                "1.0.0.1/32",
                "8.8.8.8/32",
                "8.8.4.4/32",
                "9.9.9.9/32",
                "149.112.112.112/32"
            ],
            "outbound": "proxy"
        }),
    ]);

    // Процессы по правилам пользователя
    let mut proxy_processes = vec![];
    if let Some(rules) = routing_rules {
        if rules.routing_mode == RoutingMode::Rule {
            for p in &rules.processes {
                if !proxy_processes.contains(p) {
                    proxy_processes.push(p.clone());
                }
            }
            if rules.geo_rules.iter().any(|r| r == "telegram_combo") {
                for p in ["telegram.exe", "Telegram.exe", "tg.exe", "tdata.exe"] {
                    let s = p.to_string();
                    if !proxy_processes.contains(&s) {
                        proxy_processes.push(s);
                    }
                }
            }
            if rules.geo_rules.iter().any(|r| r == "discord_combo") {
                for p in ["discord.exe", "Discord.exe", "Update.exe"] {
                    let s = p.to_string();
                    if !proxy_processes.contains(&s) {
                        proxy_processes.push(s);
                    }
                }
            }
        }
    }
    if !proxy_processes.is_empty() {
        route_rules.push(json!({
            "process_name": proxy_processes,
            "outbound": "proxy"
        }));
    }

    let (rule_sets, final_route) = crate::rule_sets::apply(&mut route_rules, routing_rules, app_data_dir)?;
    let rule_sets = rule_sets.values();

    let mut route_obj = json!({
        "auto_detect_interface": true,
        "find_process": true,
        "default_domain_resolver": "local-dns",
        "rules": route_rules,
        "final": final_route
    });

    if !rule_sets.is_empty() {
        route_obj["rule_set"] = json!(rule_sets);
    }

    config["route"] = route_obj;

    serde_json::to_string_pretty(&config)
        .map_err(|e| format!("Ошибка сериализации JSON sing-box: {}", e))
}

/// Базовая валидация UUID (8-4-4-4-12 hex символов)
fn validate_uuid(uuid: &str) -> Result<(), String> {
    if uuid.len() != 36 {
        return Err(format!(
            "Неверная длина UUID: {} символов (ожидается 36)",
            uuid.len()
        ));
    }

    let dashes_at: Vec<usize> = uuid
        .chars()
        .enumerate()
        .filter(|(_, c)| *c == '-')
        .map(|(i, _)| i)
        .collect();

    if dashes_at != vec![8, 13, 18, 23] {
        return Err(
            "Неверный формат UUID. Ожидается: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx".to_string(),
        );
    }

    for (i, c) in uuid.chars().enumerate() {
        if c == '-' {
            continue;
        }
        if !c.is_ascii_hexdigit() {
            return Err(format!(
                "Неверный символ '{}' в UUID на позиции {} (допустимы только 0-9, a-f, A-F)",
                c, i
            ));
        }
    }

    Ok(())
}

// ============================================================
// Тесты (cargo test)
// ============================================================
#[cfg(test)]
mod tests {
    use super::*;

    const TEST_VLESS_URL: &str = "vless://550e8400-e29b-41d4-a716-446655440000@192.168.1.1:443\
        ?type=tcp&encryption=none&security=reality\
        &pbk=testPublicKey123456789012345678901234567890\
        &fp=chrome&sni=www.google.com&sid=abcdef12\
        &spx=%2F&flow=xtls-rprx-vision#MyServer";

    const TEST_XHTTP_URL: &str = "vless://550e8400-e29b-41d4-a716-446655440000@1.2.3.4:443\
        ?type=xhttp&path=%2Fcustom-path&mode=auto&security=reality\
        &pbk=testPublicKey123456789012345678901234567890\
        &fp=chrome&sni=www.google.com&sid=abcdef12#MyXhttpServer";

    const TEST_HYSTERIA2_URL: &str = "hysteria2://mySecretPass123@my.server.com:8443\
        ?sni=my.server.com&insecure=1&obfs=salamander&obfs-password=obfsPass123&upmbps=50&downmbps=100#MyHy2Server";

    const TEST_HY2_SHORT_URL: &str = "hy2://simplepass@1.2.3.4:443#QuickHy2";

    const TEST_HYSTERIA1_URL: &str = "hysteria://1.2.3.4:443\
        ?auth=hy1pass&sni=example.com&upmbps=30&downmbps=60#MyHy1";

    #[test]
    fn test_valid_vless_url_parses_ok() {
        let app_dir = Path::new("");
        let result = parse_proxy_url(TEST_VLESS_URL, None, app_dir);
        assert!(result.is_ok());
        if let Ok(ProxyConfig::Xray(xray_config)) = result {
            assert!(xray_config.contains("192.168.1.1"));
            assert!(xray_config.contains("192.168.1.1/32"));
            assert!(xray_config.contains("xtls-rprx-vision"));
            assert!(xray_config.contains("\"reality\""));
            assert!(xray_config.contains("\"spiderX\""));
            assert!(xray_config.contains("\"network\": \"tcp\""));
            assert!(xray_config.contains("\"protocol\": \"tun\""));
            assert!(xray_config.contains("vlessok-tun"));
            assert!(validate_with_xray(&xray_config), "Конфиг Xray для VLESS Reality должен проходить xray -test");
        } else {
            panic!("Ожидался нативный Xray для VLESS + Reality");
        }
    }

    #[test]
    fn test_vless_xhttp_parses_to_xray_native() {
        let app_dir = Path::new("");
        let result = parse_proxy_url(TEST_XHTTP_URL, None, app_dir);
        assert!(result.is_ok());
        if let Ok(ProxyConfig::Xray(xray_config)) = result {
            assert!(xray_config.contains("xhttp"));
            assert!(xray_config.contains("/custom-path"));
            assert!(xray_config.contains("reality"));
            assert!(xray_config.contains("\"protocol\": \"tun\""));
            assert!(xray_config.contains("vlessok-tun"));
            assert!(xray_config.contains("1.2.3.4/32"));
            assert!(validate_with_xray(&xray_config), "Конфиг Xray должен успешно проходить валидацию xray.exe");
        } else {
            panic!("Ожидался нативный Xray для VLESS + XHTTP");
        }
    }

    #[test]
    fn test_vless_xhttp_tls_mode() {
        let app_dir = Path::new("");
        let url = "vless://550e8400-e29b-41d4-a716-446655440000@vpn.example.com:443\
            ?type=xhttp&path=%2Fstream&mode=stream-up&security=tls&sni=vpn.example.com#XhttpTls";
        let result = parse_proxy_url(url, None, app_dir);
        assert!(result.is_ok());
        if let Ok(ProxyConfig::Xray(xray_config)) = result {
            assert!(xray_config.contains("\"stream-up\""));
            assert!(xray_config.contains("\"/stream\""));
            assert!(xray_config.contains("\"tls\""));
            assert!(xray_config.contains("\"full:vpn.example.com\""));
            assert!(validate_with_xray(&xray_config));
        } else {
            panic!("Ожидался нативный Xray для VLESS + XHTTP TLS");
        }
    }

    #[test]
    fn test_vless_splithttp() {
        let app_dir = Path::new("");
        let url = "vless://550e8400-e29b-41d4-a716-446655440000@vpn.splithttp.com:443\
            ?type=splithttp&path=%2Fsplit&security=tls&sni=vpn.splithttp.com#SplitHttp";
        let result = parse_proxy_url(url, None, app_dir);
        assert!(result.is_ok());
        if let Ok(ProxyConfig::Xray(xray_config)) = result {
            assert!(xray_config.contains("xhttp"));
            assert!(xray_config.contains("/split"));
            assert!(validate_with_xray(&xray_config));
        } else {
            panic!("Ожидался нативный Xray для splithttp");
        }
    }

    #[test]
    fn test_vless_ws_and_grpc() {
        let app_dir = Path::new("");
        let ws_url = "vless://550e8400-e29b-41d4-a716-446655440000@1.2.3.4:443\
            ?type=ws&path=%2Fmyws&host=example.com&security=tls&sni=example.com#WsNode";
        let ws_res = parse_proxy_url(ws_url, None, app_dir);
        assert!(ws_res.is_ok());
        if let Ok(ProxyConfig::SingBox(cfg)) = ws_res {
            assert!(cfg.contains("\"type\": \"ws\""));
            assert!(cfg.contains("/myws"));
            assert!(validate_with_singbox(&cfg));
        }

        let grpc_url = "vless://550e8400-e29b-41d4-a716-446655440000@1.2.3.4:443\
            ?type=grpc&serviceName=my-service&security=tls&sni=example.com#GrpcNode";
        let grpc_res = parse_proxy_url(grpc_url, None, app_dir);
        assert!(grpc_res.is_ok());
        if let Ok(ProxyConfig::SingBox(cfg)) = grpc_res {
            assert!(cfg.contains("\"type\": \"grpc\""));
            assert!(cfg.contains("my-service"));
            assert!(validate_with_singbox(&cfg));
        }
    }

    #[test]
    fn test_ipv6_server_parses() {
        let app_dir = Path::new("");
        let url = "vless://550e8400-e29b-41d4-a716-446655440000@[2606:4700:4700::1111]:443\
            ?security=reality&pbk=testPublicKey123456789012345678901234567890&sni=cloudflare.com#Ipv6Node";
        let result = parse_proxy_url(url, None, app_dir);
        assert!(result.is_ok());
        if let Ok(ProxyConfig::Xray(xray_config)) = result {
            assert!(xray_config.contains("2606:4700:4700::1111/128"));
            assert!(xray_config.contains("2606:4700:4700::1111"));
            assert!(validate_with_xray(&xray_config));
        } else {
            panic!("Ожидался нативный Xray для IPv6 VLESS + Reality");
        }
    }

    #[test]
    fn test_hysteria2_parses_ok() {
        let app_dir = Path::new("");
        let result = parse_proxy_url(TEST_HYSTERIA2_URL, None, app_dir);
        assert!(result.is_ok());
        if let Ok(ProxyConfig::SingBox(json_str)) = result {
            assert!(json_str.contains("\"type\": \"hysteria2\""));
            assert!(json_str.contains("mySecretPass123"));
            assert!(json_str.contains("salamander"));
            assert!(json_str.contains("obfsPass123"));
            assert!(json_str.contains("8443"));
            assert!(validate_with_singbox(&json_str), "Hysteria 2 конфиг должен проходить валидацию sing-box.exe");
        } else {
            panic!("Ожидался SingBox для Hysteria 2");
        }
    }

    #[test]
    fn test_hy2_short_scheme_parses_ok() {
        let app_dir = Path::new("");
        let result = parse_proxy_url(TEST_HY2_SHORT_URL, None, app_dir);
        assert!(result.is_ok());
        if let Ok(ProxyConfig::SingBox(json_str)) = result {
            assert!(json_str.contains("\"type\": \"hysteria2\""));
            assert!(json_str.contains("simplepass"));
            assert!(json_str.contains("1.2.3.4"));
            assert!(validate_with_singbox(&json_str));
        } else {
            panic!("Ожидался SingBox для hy2://");
        }
    }

    #[test]
    fn test_hy2_percent_encoded_and_default_port() {
        let app_dir = Path::new("");
        let url = "hy2://pass%20with%20spaces%21@vpn.myhost.com#NoPortSpecified";
        let result = parse_proxy_url(url, None, app_dir);
        assert!(result.is_ok());
        if let Ok(ProxyConfig::SingBox(json_str)) = result {
            assert!(json_str.contains("\"server_port\": 443"));
            assert!(json_str.contains("pass with spaces!"));
            assert!(validate_with_singbox(&json_str));
        }
    }

    #[test]
    fn test_hysteria1_parses_ok() {
        let app_dir = Path::new("");
        let result = parse_proxy_url(TEST_HYSTERIA1_URL, None, app_dir);
        assert!(result.is_ok());
        if let Ok(ProxyConfig::SingBox(json_str)) = result {
            assert!(json_str.contains("\"type\": \"hysteria\""));
            assert!(json_str.contains("hy1pass"));
            assert!(json_str.contains("30"));
            assert!(json_str.contains("60"));
            assert!(validate_with_singbox(&json_str));
        } else {
            panic!("Ожидался SingBox для Hysteria 1");
        }
    }

    #[test]
    fn test_invalid_uuid_returns_error() {
        let app_dir = Path::new("");
        let bad_url = "vless://not-a-uuid@1.2.3.4:443?sni=x.com&pbk=key";
        let result = parse_proxy_url(bad_url, None, app_dir);
        assert!(result.is_err());
    }

    #[test]
    fn test_custom_routing_rules() {
        let app_dir = Path::new("");
        let rules = RoutingRules {
            routing_mode: RoutingMode::Rule,
            domains: vec!["custom.domain.com".to_string()],
            processes: vec!["customapp.exe".to_string()],
            geo_rules: vec!["telegram_combo".to_string(), "discord_combo".to_string()],
        };

        let result = parse_proxy_url(TEST_VLESS_URL, Some(&rules), app_dir);
        assert!(result.is_ok());
        if let Ok(ProxyConfig::Xray(xray_config)) = result {
            assert!(xray_config.contains("domain:custom.domain.com"));
            assert!(xray_config.contains("customapp.exe"));
            assert!(xray_config.contains("telegram.exe"));
            assert!(xray_config.contains("discord.exe"));
            assert!(xray_config.contains("geosite:telegram"));
            assert!(xray_config.contains("geosite:discord"));
            assert!(validate_with_xray(&xray_config));
        } else {
            panic!("Ожидался нативный Xray для VLESS Reality с правилами маршрутизации");
        }
    }

    #[test]
    fn test_xray_native_tun_config_with_rules_and_probe() {
        let dir = tempfile::tempdir().unwrap();
        crate::russia_pack::ensure_base(dir.path()).unwrap();
        let rules = RoutingRules {
            routing_mode: RoutingMode::Rule,
            domains: vec!["custom.domain.com".to_string()],
            processes: vec!["customapp.exe".to_string()],
            geo_rules: [
                "russia_pack",
                "telegram_combo",
                "discord_combo",
                "geosite:youtube",
                "geoip:ru",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        };

        for url in [TEST_VLESS_URL, TEST_XHTTP_URL] {
            let ProxyConfig::Xray(generated) =
                parse_proxy_url(url, Some(&rules), dir.path()).unwrap()
            else {
                panic!("Ожидался нативный Xray");
            };
            let config: Value = serde_json::from_str(&generated).unwrap();
            let configured =
                crate::xray::configure_session(config, "vlessok-tun", 1392, 19053, "example.com");
            assert_eq!(configured["inbounds"][0]["settings"]["mtu"], 1392);
            let json_str = configured.to_string();
            assert!(json_str.contains("session-dns"));
            assert!(json_str.contains("dns-probe"));
            assert!(json_str.contains("geosite:youtube"));
            assert!(json_str.contains("geoip:ru"));
            assert!(json_str.contains("domain:custom.domain.com"));

            let servers = configured["dns"]["servers"].as_array().unwrap();
            let find_server = |tag: &str| servers.iter().find(|s| s["tag"] == tag).unwrap();
            assert_eq!(find_server("dns-probe")["address"], "https://1.1.1.1/dns-query");
            assert_eq!(find_server("dns-probe-fallback")["address"], "https://8.8.8.8/dns-query");
            assert!(!servers.iter().any(|s| s["tag"] == "dns-local" || s["tag"] == "dns-local-fallback"));
            assert_eq!(find_server("dns-remote")["address"], "https://1.1.1.1/dns-query");
            assert_eq!(find_server("dns-remote-fallback")["address"], "https://8.8.8.8/dns-query");

            let rules_arr = configured["routing"]["rules"].as_array().unwrap();
            assert!(rules_arr.iter().any(|r| {
                r["outboundTag"] == "proxy"
                    && r["inboundTag"].as_array().is_some_and(|tags| {
                        tags.contains(&json!("dns-probe")) && tags.contains(&json!("dns-probe-fallback"))
                    })
            }));
            assert!(rules_arr.iter().any(|r| {
                r["outboundTag"] == "proxy"
                    && r["inboundTag"].as_array().is_some_and(|tags| {
                        tags.contains(&json!("dns-remote")) && tags.contains(&json!("dns-remote-fallback"))
                    })
            }));
            assert!(!rules_arr.iter().any(|r| {
                r["inboundTag"].as_array().is_some_and(|tags| {
                    tags.contains(&json!("dns-local")) || tags.contains(&json!("dns-local-fallback"))
                })
            }));

            assert!(validate_with_xray(&json_str));
        }
    }

    #[test]
    fn test_session_config_deduplicates_presets_and_manual_lists() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("geo-v1.13");
        std::fs::create_dir(&cache).unwrap();
        let source = dir.path().join("fixture.json");
        std::fs::write(&source, r#"{"version":1,"rules":[{"domain_suffix":["example.com"]}]}"#).unwrap();
        let core = Path::new("binaries/sing-box.exe");
        for tag in ["geosite-telegram", "geosite-discord", "geosite-category-ads-all"] {
            assert!(std::process::Command::new(core)
                .args(["rule-set", "compile", "--output"]).arg(cache.join(format!("{tag}.srs"))
                ).arg(&source).status().unwrap().success());
        }
        crate::russia_pack::ensure_base(dir.path()).unwrap();
        let rules = RoutingRules {
            geo_rules: ["telegram_combo", "geosite:telegram", "discord_combo", "geosite:discord",
                "geosite:category-ads-all", "russia_pack"].into_iter().map(str::to_owned).collect(),
            ..RoutingRules::default()
        };
        let singbox_url = "vless://550e8400-e29b-41d4-a716-446655440000@192.168.1.1:443?type=tcp&security=tls&sni=example.com";
        let generated = vless_url_to_singbox_config(singbox_url, Some(&rules), dir.path()).unwrap();
        let config: Value = serde_json::from_str(&generated).unwrap();
        for tag in ["geosite-telegram", "geosite-discord", "geosite-category-ads-all"] {
            assert_eq!(config["route"]["rule_set"].as_array().unwrap().iter()
                .filter(|rule| rule["tag"] == tag).count(), 1);
        }
        let config = crate::singbox::configure_session(config, "vlessok-tun", 1392, "127.0.0.1:19090",
            "fixture", 19053);
        assert_eq!(config["inbounds"][0]["mtu"], 1392);
        assert!(validate_with_singbox(&config.to_string()));
    }

    #[test]
    fn test_hy2_pin_is_rejected_at_import() {
        let url = "hy2://pass@1.2.3.4:443?insecure=1&pinSHA256=abcdef123456";
        assert!(validate_profile(url).unwrap_err().contains("pinSHA256"));
    }

    #[test]
    fn test_hy2_preserves_auth_and_rejects_bad_ports() {
        for url in [
            "hy2://de%3Amo:fix%40ture@203.0.113.1",
            "hysteria2://de%3Amo%3Afix%40ture@203.0.113.1",
        ] {
            let profile = parse_profile(url).unwrap();
            assert_eq!(profile.outbound["password"], "de:mo:fix@ture");
        }
        for url in [
            "hy2://pass@203.0.113.1:443,0",
            "hy2://pass@203.0.113.1:443,",
            "hy2://pass@203.0.113.1?mport=443,65536",
            "hy2://pass@203.0.113.1?mport=443,6000-5000",
            "hy2://invalid%FF@203.0.113.1",
        ] {
            assert!(validate_profile(url).is_err(), "{url}");
        }
    }

    #[test]
    fn test_hy2_port_hopping_authority_and_mport() {
        let app_dir = Path::new("");

        let url_auth = "hy2://pass@1.2.3.4:20000-30000?sni=example.com#Hop1";
        let res_auth = parse_proxy_url(url_auth, None, app_dir).unwrap();
        if let ProxyConfig::SingBox(json_str) = res_auth {
            assert!(json_str.contains("\"server_ports\""), "Должен быть server_ports");
            assert!(json_str.contains("20000:30000"), "Диапазон должен быть в формате 20000:30000");
            assert!(!json_str.contains("\"server_port\""), "Не должно быть server_port при server_ports");
            assert!(validate_with_singbox(&json_str), "Port hopping authority должен проходить sing-box check");
        } else {
            panic!("Ожидался SingBox");
        }

        let url_mport = "hy2://pass@[2606:4700::1]:443?mport=443,20000-30000&sni=example.com#Hop2";
        let res_mport = parse_proxy_url(url_mport, None, app_dir).unwrap();
        if let ProxyConfig::SingBox(json_str) = res_mport {
            assert!(json_str.contains("443:443"));
            assert!(json_str.contains("20000:30000"));
            assert!(!json_str.contains("\"server_port\""));
            assert!(validate_with_singbox(&json_str), "mport должен проходить sing-box check");
        } else {
            panic!("Ожидался SingBox");
        }
    }

    #[test]
    fn test_xhttp_insecure_without_pcs_returns_error() {
        let app_dir = Path::new("");
        let url = "vless://550e8400-e29b-41d4-a716-446655440000@vpn.example.com:443\
            ?type=xhttp&path=%2Fstream&security=tls&sni=vpn.example.com&insecure=1#BadTls";
        let result = parse_proxy_url(url, None, app_dir);
        assert!(result.is_err(), "insecure=1 без pcs должен возвращать понятную ошибку");
    }

    #[test]
    fn test_xhttp_security_none_public_ip_returns_error() {
        let app_dir = Path::new("");
        let url = "vless://550e8400-e29b-41d4-a716-446655440000@1.2.3.4:443\
            ?type=xhttp&path=%2Fstream&security=none#PublicPlaintext";
        let result = parse_proxy_url(url, None, app_dir);
        assert!(result.is_err(), "security=none до публичного адреса должен возвращать ошибку");

        let local_url = "vless://550e8400-e29b-41d4-a716-446655440000@127.0.0.1:8443\
            ?type=xhttp&path=%2Fstream&security=none#LocalPlaintext";
        let local_res = parse_proxy_url(local_url, None, app_dir);
        assert!(local_res.is_ok(), "security=none для localhost/127.0.0.1 должен работать");
        if let Ok(ProxyConfig::Xray(xray_config)) = local_res {
            assert!(validate_with_xray(&xray_config));
        }
    }

    #[test]
    fn test_digit_prefixed_domain_is_not_treated_as_ip() {
        let app_dir = Path::new("");
        let url = "vless://550e8400-e29b-41d4-a716-446655440000@1vpn.example.com:443\
            ?security=tls&sni=1vpn.example.com&alpn=h2,http/1.1&insecure=1#DigitDomain";
        let result = parse_proxy_url(url, None, app_dir).unwrap();
        if let ProxyConfig::SingBox(cfg) = result {
            assert!(!cfg.contains("1vpn.example.com/32"), "Домен с цифры не должен считаться IP");
            assert!(cfg.contains("\"alpn\""));
            assert!(cfg.contains("\"insecure\": true"));
            assert!(validate_with_singbox(&cfg), "Конфиг с alpn и insecure должен проходить sing-box check");
        } else {
            panic!("Ожидался SingBox");
        }
    }

    #[test]
    fn test_xhttp_extra_and_alpn() {
        let app_dir = Path::new("");
        let url = "vless://550e8400-e29b-41d4-a716-446655440000@vpn.example.com:443\
            ?type=xhttp&path=%2Fx&security=tls&sni=vpn.example.com&alpn=h2&extra=%7B%22scMaxEachPostBytes%22%3A1000000%7D#ExtraTest";
        let result = parse_proxy_url(url, None, app_dir).unwrap();
        if let ProxyConfig::Xray(xray_config) = result {
            assert!(xray_config.contains("scMaxEachPostBytes"), "extra JSON должен попадать в xhttpSettings");
            assert!(xray_config.contains("\"alpn\""), "alpn должен попадать в tlsSettings");
            assert!(validate_with_xray(&xray_config), "Xray должен принимать extra и alpn");
        } else {
            panic!("Ожидался нативный Xray");
        }
    }

    #[test]
    fn test_vless_reality_without_type_and_without_flow() {
        let app_dir = Path::new("");
        let url = "vless://550e8400-e29b-41d4-a716-446655440000@203.0.113.10:443\
            ?security=reality&encryption=none&pbk=m_mns0ruOahUd76-Lw4Tce_LXZ-mESpYpj0l2Hsa0AE\
            &fp=chrome&sni=www.microsoft.com&sid=a8c1452a1f5099b2#vless-reality";
        let result = parse_proxy_url(url, None, app_dir).unwrap();
        if let ProxyConfig::Xray(xray_config) = result {
            let v: serde_json::Value = serde_json::from_str(&xray_config).unwrap();
            let stream = &v["outbounds"][0]["streamSettings"];
            assert_eq!(stream["network"], "tcp");
            assert_eq!(stream["security"], "reality");
            assert_eq!(stream["realitySettings"]["publicKey"], "m_mns0ruOahUd76-Lw4Tce_LXZ-mESpYpj0l2Hsa0AE");
            assert_eq!(stream["realitySettings"]["shortId"], "a8c1452a1f5099b2");
            assert_eq!(stream["realitySettings"]["serverName"], "www.microsoft.com");
            assert_eq!(stream["realitySettings"]["fingerprint"], "chrome");
            let user = &v["outbounds"][0]["settings"]["vnext"][0]["users"][0];
            assert!(user.get("flow").is_none(), "flow не должен добавляться если отсутствует в URL");
            assert!(validate_with_xray(&xray_config));
        } else {
            panic!("Ожидался нативный Xray");
        }
    }

    #[test]
    fn test_vless_grpc_reality_uses_xray() {
        let app_dir = Path::new("");
        let url = "vless://550e8400-e29b-41d4-a716-446655440000@203.0.113.11:443\
            ?type=grpc&security=reality&serviceName=mygrpc&mode=multi&authority=auth.example.com\
            &pbk=m_mns0ruOahUd76-Lw4Tce_LXZ-mESpYpj0l2Hsa0AE&sni=www.microsoft.com&sid=abcdef12\
            &flow=xtls-rprx-vision#GrpcReality";
        let result = parse_proxy_url(url, None, app_dir).unwrap();
        if let ProxyConfig::Xray(xray_config) = result {
            let v: serde_json::Value = serde_json::from_str(&xray_config).unwrap();
            let stream = &v["outbounds"][0]["streamSettings"];
            assert_eq!(stream["network"], "grpc");
            assert_eq!(stream["grpcSettings"]["serviceName"], "mygrpc");
            assert_eq!(stream["grpcSettings"]["multiMode"], true);
            assert_eq!(stream["grpcSettings"]["authority"], "auth.example.com");
            let user = &v["outbounds"][0]["settings"]["vnext"][0]["users"][0];
            assert!(user.get("flow").is_none(), "flow не должен ставиться для grpc транспорта");
            assert!(validate_with_xray(&xray_config));
        } else {
            panic!("Ожидался нативный Xray для VLESS gRPC Reality");
        }
    }

    #[test]
    fn test_vless_reality_missing_pbk_returns_error() {
        let app_dir = Path::new("");
        let url = "vless://550e8400-e29b-41d4-a716-446655440000@203.0.113.10:443\
            ?security=reality&sni=www.microsoft.com#NoPbk";
        let result = parse_proxy_url(url, None, app_dir);
        assert!(result.is_err(), "Отсутствие pbk при security=reality должно возвращать ошибку");
    }

    #[test]
    fn test_leak_hardening_and_rule_precedence() {
        let dir = tempfile::tempdir().unwrap();
        crate::russia_pack::ensure_base(dir.path()).unwrap();
        let rules = RoutingRules {
            routing_mode: RoutingMode::Rule,
            domains: vec!["yandex.ru".to_string(), "ozon.ru".to_string()],
            geo_rules: vec!["russia_pack".to_string()],
            processes: vec!["custom.exe".to_string()],
        };

        // Xray (domain server)
        let xr = build_xray_config(
            serde_json::json!({"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "vpn.example.com", "port": 443, "users": [{"id": "550e8400-e29b-41d4-a716-446655440000", "encryption": "none"}]}]}, "streamSettings": {"network": "tcp", "security": "tls"}}),
            "vpn.example.com",
            Some(&rules),
            dir.path(),
        )
        .unwrap();
        let xv: serde_json::Value = serde_json::from_str(&xr).unwrap();
        assert_eq!(
            xv["inbounds"][0]["settings"]["autoSystemWfpBlockLeak"],
            serde_json::json!(["dns", "misconfigtun"])
        );
        // .local must not go to dns-local, must return NXDOMAIN in dns-out
        let local_dns = xv["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "dns-local")
            .unwrap();
        assert!(
            !local_dns["domains"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d == "domain:local")
        );
        let dns_out = xv["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "dns-out")
            .unwrap();
        assert_eq!(dns_out["settings"]["rules"][0]["domain"][0], "domain:local");
        assert_eq!(dns_out["settings"]["rules"][0]["action"], "return");
        assert_eq!(dns_out["settings"]["rules"][0]["rCode"], 3);

        let xrules = xv["routing"]["rules"].as_array().unwrap();
        let x_dot = xrules
            .iter()
            .position(|r| r["port"] == "853" && r["outboundTag"] == "proxy")
            .expect("xray DoT/DoQ rule missing");
        let x_doh_dom = xrules
            .iter()
            .position(|r| {
                r["outboundTag"] == "proxy"
                    && r["domain"]
                        .as_array()
                        .is_some_and(|d| d.iter().any(|v| v == "domain:cloudflare-dns.com"))
            })
            .expect("xray DoH domain rule missing");
        let x_doh_ip = xrules
            .iter()
            .position(|r| {
                r["outboundTag"] == "proxy"
                    && r["port"] == "443"
                    && r["ip"]
                        .as_array()
                        .is_some_and(|ips| ips.iter().any(|v| v == "1.1.1.1/32"))
            })
            .expect("xray DoH IP rule missing");
        let x_user_dom = xrules
            .iter()
            .position(|r| {
                r["outboundTag"] == "proxy"
                    && r["domain"]
                        .as_array()
                        .is_some_and(|d| d.iter().any(|v| v == "domain:yandex.ru"))
            })
            .expect("xray user domain rule missing");
        let x_yandex = xrules
            .iter()
            .position(|r| {
                r["outboundTag"] == "direct"
                    && r["domain"]
                        .as_array()
                        .is_some_and(|d| d.iter().any(|v| v == "yandex"))
            })
            .expect("xray yandex direct rule missing");
        let x_inside = xrules
            .iter()
            .position(|r| {
                r["outboundTag"] == "proxy"
                    && r["domain"]
                        .as_array()
                        .is_some_and(|d| d.iter().any(|v| v == "domain:showip.net"))
            })
            .expect("xray inside rule missing");
        let x_outside = xrules
            .iter()
            .position(|r| {
                r["outboundTag"] == "direct"
                    && r["domain"]
                        .as_array()
                        .is_some_and(|d| d.iter().any(|v| v == "domain:showip.net"))
            })
            .expect("xray outside rule missing");
        assert!(x_dot < x_user_dom && x_doh_dom < x_user_dom && x_doh_ip < x_user_dom);
        assert!(x_user_dom < x_yandex);
        assert!(x_user_dom < x_outside);
        assert!(x_inside < x_outside);
        assert!(validate_with_xray(&xr));

        // Xray (IP server): dns-local must be omitted
        let xr_ip = build_xray_config(
            serde_json::json!({"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "203.0.113.10", "port": 443, "users": [{"id": "550e8400-e29b-41d4-a716-446655440000", "encryption": "none"}]}]}, "streamSettings": {"network": "tcp", "security": "tls"}}),
            "203.0.113.10",
            Some(&rules),
            dir.path(),
        )
        .unwrap();
        let xvip: serde_json::Value = serde_json::from_str(&xr_ip).unwrap();
        assert!(
            !xvip["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["tag"] == "dns-local" || s["tag"] == "dns-local-fallback")
        );
        assert!(validate_with_xray(&xr_ip));

        // sing-box
        let sb = parse_proxy_url(
            "vless://550e8400-e29b-41d4-a716-446655440000@vpn.example.com:443?type=tcp&security=tls&sni=vpn.example.com#TlsTcp",
            Some(&rules),
            dir.path(),
        )
        .unwrap();
        let ProxyConfig::SingBox(sb_cfg) = sb else {
            panic!("expected sing-box config");
        };
        let sv: serde_json::Value = serde_json::from_str(&sb_cfg).unwrap();
        assert!(
            sv["dns"]["rules"].as_array().unwrap().iter().any(|r| {
                r["action"] == "predefined"
                    && r["rcode"] == "NXDOMAIN"
                    && r["domain_suffix"] == serde_json::json!(["local"])
            })
        );
        let srules = sv["route"]["rules"].as_array().unwrap();
        let s_dot = srules
            .iter()
            .position(|r| r["port"] == serde_json::json!([853]) && r["outbound"] == "proxy")
            .expect("sing-box DoT/DoQ rule missing");
        let s_doh_dom = srules
            .iter()
            .position(|r| {
                r["outbound"] == "proxy"
                    && r["domain_suffix"] == serde_json::json!(["cloudflare-dns.com"])
            })
            .expect("sing-box DoH domain rule missing");
        let s_doh_ip = srules
            .iter()
            .position(|r| {
                r["outbound"] == "proxy"
                    && r["port"] == serde_json::json!([443])
                    && r["ip_cidr"]
                        .as_array()
                        .is_some_and(|ips| ips.iter().any(|v| v == "1.1.1.1/32"))
            })
            .expect("sing-box DoH IP rule missing");
        let s_user_dom = srules
            .iter()
            .position(|r| {
                r["outbound"] == "proxy"
                    && r["domain_suffix"]
                        .as_array()
                        .is_some_and(|d| d.iter().any(|v| v == "yandex.ru"))
            })
            .expect("sing-box user domain rule missing");
        let s_yandex = srules
            .iter()
            .position(|r| {
                r["outbound"] == "direct"
                    && r["domain_keyword"]
                        .as_array()
                        .is_some_and(|d| d.iter().any(|v| v == "yandex"))
            })
            .expect("sing-box yandex direct rule missing");
        let s_inside = srules
            .iter()
            .position(|r| r["outbound"] == "proxy" && r["rule_set"] == serde_json::json!(["inside-pack"]))
            .expect("sing-box inside rule missing");
        let s_outside = srules
            .iter()
            .position(|r| r["outbound"] == "direct" && r["rule_set"] == serde_json::json!(["outside-pack"]))
            .expect("sing-box outside rule missing");
        assert!(s_dot < s_user_dom && s_doh_dom < s_user_dom && s_doh_ip < s_user_dom);
        assert!(s_user_dom < s_yandex);
        assert!(s_user_dom < s_outside);
        assert!(s_inside < s_outside);
        assert!(validate_with_singbox(&sb_cfg));
    }

    #[test]
    fn test_multicast_bypass_before_process_rules() {
        let app_dir = Path::new("");
        let rules = RoutingRules {
            routing_mode: RoutingMode::Rule,
            domains: vec![],
            geo_rules: vec![],
            processes: vec!["explorer.exe".to_string()],
        };
        let expected = ["224.0.0.0/4", "255.255.255.255/32", "ff00::/8"];

        // Xray
        let xr = build_xray_config(
            serde_json::json!({"tag": "proxy", "protocol": "blackhole"}),
            "example.com",
            Some(&rules),
            app_dir,
        )
        .unwrap();
        let xv: serde_json::Value = serde_json::from_str(&xr).unwrap();
        let xrules = xv["routing"]["rules"].as_array().unwrap();
        let mcast_idx = xrules
            .iter()
            .position(|r| {
                r["outboundTag"] == "direct"
                    && r["ip"].as_array().is_some_and(|ips| {
                        expected.iter().all(|c| ips.iter().any(|v| v == *c))
                    })
            })
            .expect("xray direct multicast rule missing");
        let proc_idx = xrules
            .iter()
            .position(|r| r.get("process").is_some() && r["outboundTag"] == "proxy")
            .expect("xray proxy process rule missing");
        assert!(mcast_idx < proc_idx, "xray multicast rule must precede process rules");

        // sing-box
        let sb = parse_proxy_url(
            "vless://550e8400-e29b-41d4-a716-446655440000@vpn.example.com:443?type=tcp&security=tls&sni=vpn.example.com#TlsTcp",
            Some(&rules),
            app_dir,
        )
        .unwrap();
        let ProxyConfig::SingBox(sb_cfg) = sb else {
            panic!("expected sing-box config");
        };
        let sv: serde_json::Value = serde_json::from_str(&sb_cfg).unwrap();
        let srules = sv["route"]["rules"].as_array().unwrap();
        let sb_mcast_idx = srules
            .iter()
            .position(|r| {
                r["outbound"] == "direct"
                    && r["ip_cidr"].as_array().is_some_and(|ips| {
                        expected.iter().all(|c| ips.iter().any(|v| v == *c))
                    })
            })
            .expect("sing-box direct multicast rule missing");
        let sb_proc_idx = srules
            .iter()
            .position(|r| r.get("process_name").is_some() && r["outbound"] == "proxy")
            .expect("sing-box proxy process rule missing");
        assert!(sb_mcast_idx < sb_proc_idx, "sing-box multicast rule must precede process rules");
        assert!(validate_with_singbox(&sb_cfg));
    }

    #[test]
    fn test_vless_tls_tcp_stays_singbox_only() {
        let app_dir = Path::new("");
        let url = "vless://550e8400-e29b-41d4-a716-446655440000@vpn.example.com:443\
            ?type=tcp&security=tls&sni=vpn.example.com#TlsTcp";
        let result = parse_proxy_url(url, None, app_dir).unwrap();
        if let ProxyConfig::SingBox(cfg) = result {
            assert!(cfg.contains("\"type\": \"vless\""));
            assert!(validate_with_singbox(&cfg));
        } else {
            panic!("Обычный VLESS + TLS должен оставаться на SingBox");
        }
    }

    fn validate_with_singbox(json_content: &str) -> bool {
        let bin_candidates = [
            Path::new("binaries").join("sing-box.exe"),
            Path::new("src-tauri").join("binaries").join("sing-box.exe"),
            Path::new("..").join("src-tauri").join("binaries").join("sing-box.exe"),
        ];
        let bin = bin_candidates.into_iter().find(|p| p.exists());
        let bin_path = match bin {
            Some(b) => b,
            None => { eprintln!("Бинарник ядра для проверки конфига отсутствует"); return false; }
        };

        static SB_CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = SB_CTR.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let temp_file = std::env::temp_dir().join(format!("vlessok-test-sb-{}-{}.json", std::process::id(), id));
        
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&temp_file).unwrap();
            f.write_all(json_content.as_bytes()).unwrap();
            f.flush().unwrap();
        }

        let output = std::process::Command::new(bin_path)
            .arg("check")
            .arg("-c")
            .arg(&temp_file)
            .output();

        let _ = std::fs::remove_file(temp_file);
        match output {
            Ok(o) => {
                if !o.status.success() {
                    eprintln!("sing-box check failed:\nSTDOUT: {}\nSTDERR: {}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr));
                }
                o.status.success()
            }
            Err(e) => {
                eprintln!("sing-box spawn error: {}", e);
                false
            }
        }
    }

    fn validate_with_xray(json_content: &str) -> bool {
        let bin_candidates = [
            Path::new("binaries").join("xray.exe"),
            Path::new("src-tauri").join("binaries").join("xray.exe"),
            Path::new("..").join("src-tauri").join("binaries").join("xray.exe"),
        ];
        let bin = bin_candidates.into_iter().find(|p| p.exists());
        let bin_path = match bin {
            Some(b) => b,
            None => { eprintln!("Бинарник ядра для проверки конфига отсутствует"); return false; }
        };

        static XR_CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = XR_CTR.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let temp_file = std::env::temp_dir().join(format!("vlessok-test-xr-{}-{}.json", std::process::id(), id));

        {
            use std::io::Write;
            let mut f = std::fs::File::create(&temp_file).unwrap();
            f.write_all(json_content.as_bytes()).unwrap();
            f.flush().unwrap();
        }

        let output = std::process::Command::new(bin_path)
            .arg("-test")
            .arg("-c")
            .arg(&temp_file)
            .output();

        let _ = std::fs::remove_file(temp_file);
        match output {
            Ok(o) => {
                if !o.status.success() {
                    eprintln!("xray test failed:\nSTDOUT: {}\nSTDERR: {}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr));
                }
                o.status.success()
            }
            Err(e) => {
                eprintln!("xray spawn error: {}", e);
                false
            }
        }
    }
}
