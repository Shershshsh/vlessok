mod config;
mod core_process;
mod logging;
mod network;
mod platform;
pub mod routing;
mod rule_sets;
pub mod russia_pack;
mod session;
mod singbox;
mod updater;
mod xray;

use session::{Connections, SessionService, Status};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::{Manager, State};

struct AppState {
    routing_rules: Mutex<routing::RoutingRules>,
    icon_cache: Mutex<std::collections::HashMap<String, String>>,
    closing: AtomicBool,
}

#[tauri::command]
fn connect_vless(url: String, replace: bool, state: State<'_, AppState>, service: State<'_, SessionService>) -> Result<(), String> {
    let rules = state.routing_rules.lock().unwrap();
    if state.closing.load(Ordering::Acquire) {
        return Err("Приложение завершает работу".into());
    }
    service.connect(url, rules.clone(), replace)
}

#[tauri::command]
fn refresh_session(state: State<'_, AppState>, service: State<'_, SessionService>) -> Result<(), String> {
    let rules = state.routing_rules.lock().unwrap();
    service.refresh(rules.clone())
}

#[tauri::command]
fn session_status(service: State<'_, SessionService>) -> Status {
    service.status()
}

#[tauri::command]
fn validate_profile(url: String) -> Result<(), String> {
    config::validate_profile(&url)
}

#[tauri::command]
async fn session_connections(app: tauri::AppHandle) -> Result<Connections, String> {
    tauri::async_runtime::spawn_blocking(move || app.state::<SessionService>().connections())
        .await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn export_diagnostics(service: State<'_, SessionService>) -> Result<String, String> {
    service.diagnostics()
}

async fn wait_for_cleanup(
    rx: std::sync::mpsc::Receiver<Result<(), String>>,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        rx.recv().map_err(|_| "Менеджер сессии завершён".to_string())?
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn disconnect(service: State<'_, SessionService>) -> Result<(), String> {
    wait_for_cleanup(service.stop(false, false)?).await
}

#[tauri::command]
async fn reset_network(service: State<'_, SessionService>) -> Result<String, String> {
    wait_for_cleanup(service.stop(true, false)?).await?;
    Ok("Сессия закрыта, параметры DNS восстановлены, кэш очищен.".into())
}

#[tauri::command]
fn is_admin() -> bool {
    crate::platform::windows::is_elevated()
}

fn resolve_logs_dir() -> std::path::PathBuf {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            return dir.join("logs");
        }
    }
    std::path::PathBuf::from("logs")
}

#[tauri::command]
fn set_debug_logging(enabled: bool) -> Result<(), String> {
    let logs_dir = resolve_logs_dir();
    std::fs::create_dir_all(&logs_dir).map_err(|error| error.to_string())?;
    let marker = logs_dir.join("debug.enabled");
    if enabled {
        std::fs::File::create(marker).map_err(|error| error.to_string())?;
    } else if let Err(error) = std::fs::remove_file(marker) {
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(error.to_string());
        }
    }
    Ok(())
}

#[tauri::command]
fn relaunch_as_admin() -> Result<(), String> {
    log::info!("Перезапуск с правами администратора...");
    let exe_path = std::env::current_exe().map_err(|e| e.to_string())?;
    
    // Запускаем через PowerShell с запросом UAC
    let status = std::process::Command::new("powershell")
        .arg("-Command")
        .arg(format!("Start-Process '{}' -Verb RunAs", exe_path.display()))
        .status()
        .map_err(|e| format!("Ошибка при вызове PowerShell: {}", e))?;
    
    if status.success() {
        std::process::exit(0);
    }
    Err("Пользователь отменил запрос прав или произошла ошибка".to_string())
}



fn parse_external_ip(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    trimmed.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string())
}

#[tauri::command]
async fn get_current_external_ip() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| {
        use std::io::Read;

        let agent = ureq::AgentBuilder::new()
            .try_proxy_from_env(false)
            .redirects(0)
            .timeout(std::time::Duration::from_secs(3))
            .build();
        for url in [
            "https://api.ipify.org",
            "https://ifconfig.me/ip",
            "https://icanhazip.com",
        ] {
            let Ok(response) = agent.get(url).call() else {
                continue;
            };
            let mut buf = Vec::with_capacity(256);
            if response.into_reader().take(256).read_to_end(&mut buf).is_err() {
                continue;
            }
            if let Ok(text) = std::str::from_utf8(&buf) {
                if let Some(ip) = parse_external_ip(text) {
                    return Ok(ip);
                }
            }
        }
        Err("Не удалось определить IP".to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

fn parse_ping_ms(out: &[u8]) -> Option<u64> {
    for line in out.split(|&b| b == b'\n') {
        let Some(ttl_pos) = line.windows(4).position(|w| w.eq_ignore_ascii_case(b"TTL=")) else {
            continue;
        };
        let before_ttl = line[..ttl_pos]
            .iter()
            .rposition(|b| !b.is_ascii_whitespace())
            .map_or(&[][..], |end| &line[..=end]);
        let token = before_ttl.rsplit(|b| b.is_ascii_whitespace()).next()?;
        let sep = token.iter().position(|&b| b == b'=' || b == b'<')?;
        let digits: Vec<u8> = token[sep + 1..]
            .iter()
            .copied()
            .take_while(u8::is_ascii_digit)
            .collect();
        if digits.is_empty() {
            return None;
        }
        let ms = std::str::from_utf8(&digits).ok()?.parse::<u64>().ok()?;
        return Some(ms.max(1));
    }
    None
}

fn measure_ping(url: &str) -> Result<u64, String> {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs};
    use std::time::{Duration, Instant};
    use url::Url;

    let (normalized_url, _) = config::normalize_port_hopping_url(url.trim())?;
    let parsed = Url::parse(&normalized_url).map_err(|e| format!("Invalid URL: {e}"))?;
    let raw_host = parsed.host_str().ok_or("No host in URL")?;
    let host = raw_host.trim_start_matches('[').trim_end_matches(']');
    let port = parsed.port().unwrap_or(443);

    let addr: SocketAddr = if let Ok(ip) = host.parse::<IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        let mut addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("DNS resolution failed: {e}"))?
            .collect();
        addrs
            .iter()
            .copied()
            .find(SocketAddr::is_ipv4)
            .or_else(|| addrs.drain(..).next())
            .ok_or("Could not resolve address")?
    };

    let route = match network::physical_route(session::TUN_NAME) {
        Ok(route) => route,
        Err(error) => {
            log::warn!("Определение физического интерфейса для пинга: {error}");
            None
        }
    };

    let timeout = Duration::from_millis(2500);
    if let (Some(route), SocketAddr::V4(target_v4)) = (&route, addr) {
        log::debug!(
            "Пинг {addr} через физический интерфейс {} ({})",
            route.alias,
            route.address
        );
        let local_ip = route
            .address
            .parse::<Ipv4Addr>()
            .map_err(|e| format!("Invalid physical interface IP {}: {e}", route.address))?;
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .map_err(|e| format!("Socket error: {e}"))?;
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            use windows::Win32::Networking::WinSock::{
                setsockopt, IPPROTO_IP, IP_UNICAST_IF, SOCKET,
            };
            let if_bytes = route.interface_index.to_be_bytes();
            let rc = unsafe {
                setsockopt(
                    SOCKET(sock.as_raw_socket() as usize),
                    IPPROTO_IP.0,
                    IP_UNICAST_IF,
                    Some(&if_bytes),
                )
            };
            if rc != 0 {
                log::warn!(
                    "IP_UNICAST_IF({}) завершился с кодом {}",
                    route.interface_index,
                    rc
                );
            }
        }
        sock.bind(&SocketAddr::V4(SocketAddrV4::new(local_ip, 0)).into())
            .map_err(|e| format!("Bind physical interface {}: {e}", route.address))?;
        let start = Instant::now();
        if sock
            .connect_timeout(&SocketAddr::V4(target_v4).into(), timeout)
            .is_ok()
        {
            return Ok((start.elapsed().as_millis() as u64).max(1));
        }
    } else {
        let start = Instant::now();
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return Ok((start.elapsed().as_millis() as u64).max(1));
        }
    }

    // Для UDP-протоколов (Hysteria) TCP порт может быть закрыт, пробуем ICMP пинг
    let ip_str = addr.ip().to_string();
    let mut cmd = std::process::Command::new("ping");
    cmd.args(["-n", "1", "-w", "2000"]);
    if let (Some(route), SocketAddr::V4(_)) = (&route, addr) {
        cmd.args(["-S", &route.address]);
    }
    cmd.arg(&ip_str);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    if let Ok(output) = cmd.output() {
        if output.status.success() {
            if let Some(ms) = parse_ping_ms(&output.stdout) {
                return Ok(ms);
            }
        }
    }

    Err("Connection failed (TCP & ICMP unreachable)".to_string())
}

#[tauri::command]
async fn check_ping(url: String) -> Result<u64, String> {
    tauri::async_runtime::spawn_blocking(move || measure_ping(&url))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn open_connections_window(app: tauri::AppHandle) -> Result<(), String> {
    log::info!("Открытие окна мониторинга соединений");
    
    // Если окно уже существует, просто фокусируемся на нем
    if let Some(window) = app.get_webview_window("connections") {
        window.set_focus().map_err(|e| e.to_string())?;
        return Ok(());
    }

    // Иначе создаем новое
    tauri::WebviewWindowBuilder::new(
        &app,
        "connections",
        tauri::WebviewUrl::App("/connections.html".into())
    )
    .title("Монитор соединений")
    .decorations(false)
    .shadow(true)
    .inner_size(680.0, 600.0)
    .min_inner_size(400.0, 440.0)
    .max_inner_size(1200.0, 960.0)
    .build()
    .map_err(|e| format!("Ошибка создания окна: {}", e))?;

    Ok(())
}

// ============================================================
// Админские функции и сеть
// ============================================================

// ============================================================
// Команды маршрутизации
// ============================================================

#[tauri::command]
fn get_routing_rules(state: State<'_, AppState>) -> routing::RoutingRules {
    state.routing_rules.lock().unwrap().clone()
}

fn update_rules<T>(
    state: &AppState,
    app: &tauri::AppHandle,
    change: impl FnOnce(&mut routing::RoutingRules) -> Result<T, String>,
) -> Result<T, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let mut rules = state.routing_rules.lock().unwrap();
    let mut updated = rules.clone();
    let value = change(&mut updated)?;
    if updated == *rules {
        return Ok(value);
    }
    updated.save(&dir)?;
    let refresh_lists = rules.geo_rules != updated.geo_rules || rules.routing_mode != updated.routing_mode;
    *rules = updated;
    if refresh_lists {
        rule_sets::update(&dir, &rules);
    }
    Ok(value)
}

#[tauri::command]
fn import_routing_rules(
    kind: routing::RuleKind,
    entries: Vec<String>,
    state: State<'_, AppState>,
    app_handle: tauri::AppHandle,
) -> Result<routing::ImportSummary, String> {
    update_rules(&state, &app_handle, |rules| Ok(rules.import(kind, entries)))
}

#[tauri::command]
fn set_routing_mode(mode: String, state: State<'_, AppState>, app_handle: tauri::AppHandle) -> Result<(), String> {
    let mode = match mode.as_str() {
        "rule" => routing::RoutingMode::Rule,
        "global" => routing::RoutingMode::Global,
        _ => return Err("Неизвестный режим маршрутизации".into()),
    };
    update_rules(&state, &app_handle, |rules| { rules.set_mode(mode); Ok(()) })
}

#[tauri::command]
fn add_domain_rule(domain: String, state: State<'_, AppState>, app_handle: tauri::AppHandle) -> Result<String, String> {
    update_rules(&state, &app_handle, |rules| rules.add_domain(&domain))
}

#[tauri::command]
fn remove_domain_rule(domain: String, state: State<'_, AppState>, app_handle: tauri::AppHandle) -> Result<(), String> {
    update_rules(&state, &app_handle, |rules| { rules.remove_domain(&domain); Ok(()) })
}

#[tauri::command]
fn add_geo_rule(rule: String, state: State<'_, AppState>, app_handle: tauri::AppHandle) -> Result<String, String> {
    update_rules(&state, &app_handle, |rules| rules.add_geo_rule(&rule))
}

#[tauri::command]
fn remove_geo_rule(rule: String, state: State<'_, AppState>, app_handle: tauri::AppHandle) -> Result<(), String> {
    update_rules(&state, &app_handle, |rules| { rules.remove_geo_rule(&rule); Ok(()) })
}

#[tauri::command]
fn add_process_rule(process: String, state: State<'_, AppState>, app_handle: tauri::AppHandle) -> Result<String, String> {
    update_rules(&state, &app_handle, |rules| rules.add_process(&process))
}

#[tauri::command]
fn remove_process_rule(process: String, state: State<'_, AppState>, app_handle: tauri::AppHandle) -> Result<(), String> {
    update_rules(&state, &app_handle, |rules| { rules.remove_process(&process); Ok(()) })
}

#[tauri::command]
fn set_all_routing_rules(new_rules: routing::RoutingRules, state: State<'_, AppState>, app_handle: tauri::AppHandle) -> Result<(), String> {
    let validated = routing::RoutingRules::validated(new_rules)?;
    update_rules(&state, &app_handle, |rules| { *rules = validated; Ok(()) })
}

#[derive(serde::Serialize)]
struct ProcessInfo {
    name: String,
    is_app: bool,
}

#[tauri::command]
fn get_running_processes() -> Vec<ProcessInfo> {
    use std::collections::HashSet;
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, IsWindowVisible, GetWindowThreadProcessId};

    let mut sys = sysinfo::System::new_all();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);

    let mut app_pids: HashSet<u32> = HashSet::new();

    unsafe extern "system" fn enum_window_callback(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if IsWindowVisible(hwnd).into() {
            let mut pid = 0;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid != 0 {
                let pids = &mut *(lparam.0 as *mut HashSet<u32>);
                pids.insert(pid);
            }
        }
        BOOL::from(true)
    }

    unsafe {
        let _ = EnumWindows(Some(enum_window_callback), LPARAM(&mut app_pids as *mut _ as isize));
    }

    let mut apps = HashSet::new();
    let mut backgrounds = HashSet::new();

    for (pid, process) in sys.processes() {
        if let Some(name) = process.name().to_str() {
            if name.to_lowercase().ends_with(".exe") {
                if app_pids.contains(&pid.as_u32()) {
                    apps.insert(name.to_string());
                } else {
                    backgrounds.insert(name.to_string());
                }
            }
        }
    }
    
    let mut result = Vec::new();
    let mut apps_vec: Vec<_> = apps.into_iter().collect();
    apps_vec.sort_by_key(|a| a.to_lowercase());
    for a in apps_vec {
        result.push(ProcessInfo { name: a, is_app: true });
    }

    let mut bg_vec: Vec<_> = backgrounds.into_iter().collect();
    bg_vec.sort_by_key(|a| a.to_lowercase());
    for b in bg_vec {
        if !result.iter().any(|p| p.name == b) {
            result.push(ProcessInfo { name: b, is_app: false });
        }
    }

    result
}

#[tauri::command]
fn get_process_icons_batched(process_names: Vec<String>, state: State<'_, AppState>) -> std::collections::HashMap<String, String> {
    let mut cache = state.icon_cache.lock().unwrap();
    let mut missing_names = Vec::new();
    let mut result = std::collections::HashMap::new();

    for name in &process_names {
        if let Some(b64) = cache.get(name) {
            result.insert(name.clone(), b64.clone());
        } else {
            missing_names.push(name.clone());
        }
    }

    if missing_names.is_empty() {
        return result;
    }

    use sysinfo::System;
    let mut sys = System::new_all();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);

    let mut paths_to_fetch = Vec::new();
    let mut path_to_name = std::collections::HashMap::new();

    for name in missing_names {
        // Найдём путь к exe для этого имени
        let mut exe_path = String::new();
        for process in sys.processes().values() {
            if let Some(pname) = process.name().to_str() {
                if pname.to_lowercase() == name.to_lowercase() {
                    if let Some(path) = process.exe() {
                        exe_path = path.to_string_lossy().to_string();
                        break;
                    }
                }
            }
        }
        if !exe_path.is_empty() {
            paths_to_fetch.push(exe_path.clone());
            path_to_name.insert(exe_path, name);
        } else {
            // Заглушка, чтобы больше не искать
            cache.insert(name, "".to_string());
        }
    }

    if paths_to_fetch.is_empty() {
        return result;
    }

    // Формируем PS-массив путей
    let ps_array = paths_to_fetch
        .iter()
        .map(|p| format!("'{}'", p.replace("'", "''")))
        .collect::<Vec<_>>()
        .join(", ");

    let script = format!(
        r#"
        Add-Type -AssemblyName System.Drawing
        $paths = @({})
        $res = @{{}}
        foreach ($path in $paths) {{
            try {{
                $icon = [System.Drawing.Icon]::ExtractAssociatedIcon($path)
                if ($icon -ne $null) {{
                    $bmp = $icon.ToBitmap()
                    $ms = New-Object System.IO.MemoryStream
                    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
                    $res[$path] = "data:image/png;base64," + [Convert]::ToBase64String($ms.ToArray())
                }}
            }} catch {{}}
        }}
        $res | ConvertTo-Json -Compress
        "#,
        ps_array
    );

    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let output = std::process::Command::new("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .arg("-NoProfile")
        .arg("-Command")
        .arg(&script)
        .output();

    if let Ok(out) = output {
        let json_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !json_str.is_empty() {
            if let Ok(parsed) = serde_json::from_str::<std::collections::HashMap<String, String>>(&json_str) {
                for (path, b64) in parsed {
                    if let Some(name) = path_to_name.get(&path) {
                        cache.insert(name.clone(), b64.clone());
                        result.insert(name.clone(), b64);
                    }
                }
            }
        }
    }

    // Для тех, кого PowerShell не смог распарсить, ставим пустую строку в кэш
    for name in path_to_name.into_values() {
        cache.entry(name).or_default();
    }

    result
}

// ============================================================
// Точка запуска приложения
// ============================================================



#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    logging::init(&resolve_logs_dir());
    log::info!("vlessok {} запускается", env!("CARGO_PKG_VERSION"));

    let app_state = AppState {
        routing_rules: Mutex::new(routing::RoutingRules::default()),
        icon_cache: Mutex::new(std::collections::HashMap::new()),
        closing: AtomicBool::new(false),
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let path = app.path().app_data_dir()?;
            app.manage(SessionService::spawn(app.handle().clone(), path.clone()));
            
            // Пытаемся загрузить правила при старте
            match routing::RoutingRules::load(&path) {
                Ok(rules) => {
                    rule_sets::update(&path, &rules);
                    let state: State<AppState> = app.state();
                    *state.routing_rules.lock().unwrap() = rules;
                }
                Err(error) => log::error!("Загрузка правил маршрутизации: {error}"),
            }

            match russia_pack::ensure_base(&path) {
                Ok(()) => russia_pack::ensure_russia_pack_files(&path),
                Err(error) => log::error!("{error}"),
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if window.label() != "main" {
                    return;
                }
                api.prevent_close();
                let state = window.state::<AppState>();
                if state.closing.swap(true, Ordering::AcqRel) {
                    return;
                }
                let window = window.clone();
                tauri::async_runtime::spawn(async move {
                    let result = match window.state::<SessionService>().stop(false, true) {
                        Ok(reply) => wait_for_cleanup(reply).await,
                        Err(error) => Err(error),
                    };
                    if let Err(error) = result {
                        log::error!("Завершение сетевой сессии: {error}");
                        window.state::<AppState>().closing.store(false, Ordering::Release);
                    } else {
                        if let Some(monitor) = window.app_handle().get_webview_window("connections") {
                            let _ = monitor.destroy();
                        }
                        if let Err(error) = window.destroy() {
                            log::error!("Закрытие окна: {error}");
                        }
                    }
                });
            }
        })
        // Регистрируем глобальное состояние
        .manage(app_state)
        // Регистрируем команды
        .invoke_handler(tauri::generate_handler![
            updater::check_update,
            updater::install_update,
            connect_vless,
            disconnect,
            session_status,
            validate_profile,
            refresh_session,
            session_connections,
            export_diagnostics,
            is_admin,
            set_debug_logging,
            relaunch_as_admin,
            reset_network,
            get_current_external_ip,
            get_routing_rules,
            import_routing_rules,
            set_routing_mode,
            add_domain_rule,
            remove_domain_rule,
            add_geo_rule,
            remove_geo_rule,
            add_process_rule,
            remove_process_rule,
            set_all_routing_rules,
            get_running_processes,
            get_process_icons_batched,
            check_ping,
            open_connections_window
        ])
        .run(tauri::generate_context!())
        .expect("Ошибка при запуске приложения vlessok");
}

#[cfg(test)]
mod tests {
    use super::{measure_ping, parse_external_ip, parse_ping_ms};

    #[test]
    fn parses_only_valid_external_ips() {
        assert_eq!(parse_external_ip("203.0.113.5\n").as_deref(), Some("203.0.113.5"));
        assert_eq!(
            parse_external_ip(" 2606:4700:4700::1111 \r\n").as_deref(),
            Some("2606:4700:4700::1111")
        );
        assert_eq!(parse_external_ip("<!DOCTYPE html><html><body>ifconfig</body></html>"), None);
        assert_eq!(parse_external_ip("   "), None);
        assert_eq!(parse_external_ip("error 502 bad gateway"), None);
    }

    #[test]
    fn parses_ping_rtt_across_locales() {
        assert_eq!(
            parse_ping_ms(b"Reply from 1.1.1.1: bytes=32 time=14ms TTL=57\r\n"),
            Some(14)
        );
        assert_eq!(
            parse_ping_ms(b"Reply from 10.0.0.1: bytes=32 time<1ms TTL=128"),
            Some(1)
        );
        assert_eq!(
            parse_ping_ms(
                b"\x8e\xe2\xa2\xa5\xe2 \xae\xe2 1.1.1.1: \xe7\xa8\xe1\xab\xae \xa1\xa0\xa9\xe2=32 \xa2\xe0\xa5\xac\xef=23\xac\xe1 TTL=57"
            ),
            Some(23)
        );
        assert_eq!(parse_ping_ms(b"Request timed out."), None);
    }

    #[test]
    #[ignore]
    fn live_ping_bypasses_tun() {
        let target = std::env::var("VLESSOK_PING_TARGET")
            .expect("Укажите VLESSOK_PING_TARGET=host:port");
        let url = format!("vless://00000000-0000-0000-0000-000000000000@{target}");
        let ms = measure_ping(&url).expect("measure_ping failed");
        println!("live_ping_bypasses_tun({target}) = {ms} ms");
        assert!(ms > 1, "Ожидался реальный RTT > 1 мс, получено {ms} мс");
    }
}

