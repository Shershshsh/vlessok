use crate::config::{self, ProxyConfig};
use crate::core_process::{CoreProcess, Signals};
use crate::network::{self, Network, TunAdapter};
use crate::routing::{RoutingMode, RoutingRules};
use crate::{singbox, xray};
use serde::Serialize;
use std::collections::VecDeque;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

const START_CANCELLED: &str = "Подключение отменено";
const HEALTH_INTERVAL: Duration = Duration::from_secs(10);
pub(crate) const TUN_NAME: &str = "vlessok-tun";

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Disconnected,
    Starting,
    Ready,
    Degraded,
    Stopping,
    Failed,
}

#[derive(Clone, Serialize)]
pub struct Status {
    session_id: u64,
    revision: u64,
    phase: Phase,
    stage: &'static str,
    detail: String,
}

#[derive(Clone, Serialize)]
struct Diagnostic {
    utc: String,
    session_id: u64,
    kind: &'static str,
    dns_id: Option<u16>,
    outbound: Option<&'static str>,
    mode: Option<RoutingMode>,
}

#[derive(Clone)]
enum Monitor {
    ClashApi { address: SocketAddr, secret: String },
    XrayEvents(xray::ConnectionLog),
}

#[derive(Serialize)]
pub struct Connections {
    session_id: u64,
    connections: serde_json::Value,
}

struct Shared {
    status: Status,
    monitor: Option<Monitor>,
    diagnostics: VecDeque<Diagnostic>,
    mode: Option<RoutingMode>,
}

enum Request {
    Connect(String, RoutingRules, u64),
    Replace(String, RoutingRules, u64),
    Refresh(RoutingRules, u64),
    Stop(bool, mpsc::Sender<Result<(), String>>),
    Exit(mpsc::Sender<Result<(), String>>),
}

pub struct SessionService {
    requests: mpsc::Sender<Request>,
    shared: Arc<Mutex<Shared>>,
    epoch: Arc<AtomicU64>,
    submission: Mutex<()>,
}

impl SessionService {
    pub fn spawn(app: AppHandle, dir: PathBuf) -> Self {
        let (requests, receiver) = mpsc::channel();
        let shared = Arc::new(Mutex::new(Shared {
            status: Status {
                session_id: 0,
                revision: 0,
                phase: Phase::Disconnected,
                stage: "idle",
                detail: String::new(),
            },
            monitor: None,
            diagnostics: VecDeque::new(),
            mode: None,
        }));
        let epoch = Arc::new(AtomicU64::new(0));
        let worker = Worker {
            app,
            shared: shared.clone(),
            epoch: epoch.clone(),
            network: Network::open(&dir),
            dir,
            active: None,
            pending_rules: None,
            next_id: 0,
        };
        std::thread::spawn(move || worker.run(receiver));
        Self {
            requests,
            shared,
            epoch,
            submission: Mutex::new(()),
        }
    }

    pub fn status(&self) -> Status {
        self.shared.lock().unwrap().status.clone()
    }

    pub fn connect(&self, url: String, rules: RoutingRules, replace: bool) -> Result<(), String> {
        let _submission = self.submission.lock().unwrap();
        let epoch = self.epoch.load(Ordering::Acquire);
        self.send(if replace {
            Request::Replace(url, rules, epoch)
        } else {
            Request::Connect(url, rules, epoch)
        })
    }

    pub fn refresh(&self, rules: RoutingRules) -> Result<(), String> {
        let _submission = self.submission.lock().unwrap();
        self.send(Request::Refresh(rules, self.epoch.load(Ordering::Acquire)))
    }

    pub fn stop(
        &self,
        reset: bool,
        exit: bool,
    ) -> Result<mpsc::Receiver<Result<(), String>>, String> {
        let _submission = self.submission.lock().unwrap();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        let (tx, rx) = mpsc::channel();
        self.send(if exit {
            Request::Exit(tx)
        } else {
            Request::Stop(reset, tx)
        })?;
        Ok(rx)
    }

    fn send(&self, request: Request) -> Result<(), String> {
        self.requests
            .send(request)
            .map_err(|_| "Менеджер сессии завершён".into())
    }

    pub fn connections(&self) -> Result<Connections, String> {
        let (id, monitor) = {
            let shared = self.shared.lock().unwrap();
            (
                shared.status.session_id,
                shared
                    .monitor
                    .clone()
                    .ok_or("Контроллер сессии недоступен")?,
            )
        };
        let connections = match monitor {
            Monitor::ClashApi { address, secret } => {
                let url = format!("http://{address}/connections");
                let agent = ureq::AgentBuilder::new()
                    .try_proxy_from_env(false)
                    .redirects(0)
                    .timeout(Duration::from_secs(2))
                    .build();
                let response = agent
                    .get(&url)
                    .set("Authorization", &format!("Bearer {secret}"))
                    .call()
                    .map_err(|e| format!("Контроллер сессии: {e}"))?;
                let data: serde_json::Value = serde_json::from_reader(response.into_reader())
                    .map_err(|e| format!("Ответ контроллера: {e}"))?;
                let shared = self.shared.lock().unwrap();
                if shared.status.session_id != id || shared.monitor.is_none() {
                    return Err("Сессия сменилась во время запроса".into());
                }
                data.get("connections")
                    .filter(|value| value.is_array())
                    .ok_or("Контроллер вернул неверный формат соединений")?
                    .clone()
            }
            Monitor::XrayEvents(events) => {
                let list: Vec<serde_json::Value> = events.lock().unwrap().iter().cloned().collect();
                serde_json::Value::Array(list)
            }
        };
        Ok(Connections {
            session_id: id,
            connections,
        })
    }

    pub fn diagnostics(&self) -> Result<String, String> {
        let shared = self.shared.lock().unwrap();
        serde_json::to_string_pretty(&serde_json::json!({
            "app_version": env!("CARGO_PKG_VERSION"),
            "events": shared.diagnostics
        }))
        .map_err(|e| e.to_string())
    }
}

struct Worker {
    app: AppHandle,
    shared: Arc<Mutex<Shared>>,
    epoch: Arc<AtomicU64>,
    network: Result<Network, String>,
    dir: PathBuf,
    active: Option<Attempt>,
    pending_rules: Option<(RoutingRules, u64)>,
    next_id: u64,
}

struct Attempt {
    id: u64,
    url: String,
    rules: RoutingRules,
    epoch: u64,
    core: Option<CoreProcess>,
    core_name: &'static str,
    signals: Signals,
    tun: Option<(String, Option<TunAdapter>)>,
    probe: Option<DnsProbe>,
    route_generation: u64,
    changed_route: bool,
    failed_probes: u32,
    retried: bool,
    probe_at: Instant,
    last_tick: chrono::DateTime<chrono::Utc>,
    operational: bool,
    restore_dns: bool,
}

impl Worker {
    fn run(mut self, requests: mpsc::Receiver<Request>) {
        if let Err(error) = self.network().and_then(Network::restore_dns) {
            self.publish(0, Phase::Failed, "dns_restore", error);
        }
        match network::cleanup_stale_tuns() {
            Ok(count) if count > 0 => log::info!("Удалено устаревших TUN-адаптеров: {count}"),
            Ok(_) => {}
            Err(error) => log::warn!("Очистка устаревших TUN-адаптеров: {error}"),
        }
        loop {
            match requests.recv_timeout(Duration::from_millis(300)) {
                Ok(Request::Connect(url, rules, epoch)) => {
                    if self.epoch.load(Ordering::Acquire) == epoch
                        && !self
                            .active
                            .as_ref()
                            .is_some_and(|active| active.operational)
                    {
                        self.start(url, rules, epoch, false);
                    }
                }
                Ok(Request::Replace(url, rules, epoch)) => {
                    if self.epoch.load(Ordering::Acquire) == epoch
                        && self
                            .active
                            .as_ref()
                            .is_some_and(|active| active.operational && active.url != url)
                    {
                        self.start(url, rules, epoch, false);
                    }
                }
                Ok(Request::Refresh(rules, epoch)) => {
                    self.refresh(rules, epoch, true);
                }
                Ok(Request::Stop(reset, reply)) => {
                    let _ = reply.send(self.stop(reset));
                }
                Ok(Request::Exit(reply)) => {
                    let result = if self.active.is_none() && self.network.is_err() {
                        Ok(())
                    } else {
                        self.stop(false)
                    };
                    let exited = result.is_ok();
                    let _ = reply.send(result);
                    if exited {
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = self.stop(false);
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Some((rules, epoch)) = self.pending_rules.take() {
                        self.refresh(rules, epoch, false);
                    }
                    self.tick();
                }
            }
        }
    }

    fn network(&self) -> Result<&Network, String> {
        self.network.as_ref().map_err(Clone::clone)
    }

    fn refresh(&mut self, rules: RoutingRules, epoch: u64, notify: bool) {
        self.pending_rules = None;
        if self.epoch.load(Ordering::Acquire) != epoch {
            return;
        }
        let Some(active) = self
            .active
            .as_ref()
            .filter(|a| a.operational && a.rules != rules)
        else {
            return;
        };
        if active.core_name == "Xray" {
            self.start(active.url.clone(), rules, epoch, false);
            return;
        }
        match crate::rule_sets::missing(&self.dir, &rules) {
            Ok((required, _)) if required.is_empty() => {
                self.start(active.url.clone(), rules, epoch, false)
            }
            Ok((required, _)) => {
                if notify {
                    let _ = self.app.emit(
                        "session-message",
                        format!("Новые правила ожидают списки: {}", required.join(", ")),
                    );
                }
                self.pending_rules = Some((rules, epoch));
            }
            Err(error) => {
                let _ = self.app.emit("session-message", error);
            }
        }
    }

    fn start(&mut self, url: String, rules: RoutingRules, epoch: u64, retried: bool) {
        if self.active.is_some() && self.stop(false).is_err() {
            return;
        }
        self.next_id += 1;
        let mut attempt = Attempt::new(self.next_id, url, rules, epoch, retried);
        self.shared.lock().unwrap().mode = Some(attempt.rules.routing_mode.clone());
        let result = self.launch(&mut attempt);
        if let Err(error) = result {
            let stage = self.shared.lock().unwrap().status.stage;
            let cleanup = attempt.cleanup(self.network());
            if let Err(cleanup) = cleanup {
                self.publish(
                    attempt.id,
                    Phase::Failed,
                    stage,
                    format!("{error}\n{cleanup}"),
                );
                self.active = Some(attempt);
            } else if error == START_CANCELLED {
                self.publish(attempt.id, Phase::Disconnected, "cancelled", String::new());
            } else {
                self.publish(attempt.id, Phase::Failed, stage, error);
            }
            return;
        }
        self.active = Some(attempt);
    }

    fn launch(&self, attempt: &mut Attempt) -> Result<(), String> {
        let id = attempt.id;
        self.publish(id, Phase::Starting, "configuration", String::new());
        cancelled(&self.epoch, attempt.epoch)?;
        let network = self.network()?;
        network.restore_dns()?;
        crate::russia_pack::ensure_base(&self.dir)?;
        let parsed = config::parse_proxy_url(&attempt.url, Some(&attempt.rules), &self.dir)?;
        if matches!(parsed, ProxyConfig::SingBox(_)) {
            let (required, optional) = crate::rule_sets::missing(&self.dir, &attempt.rules)?;
            if !required.is_empty() {
                crate::rule_sets::update(&self.dir, &attempt.rules);
                return Err(format!("Обязательные списки ещё недоступны: {}. Проверьте доступ к источнику и повторите подключение.", required.join(", ")));
            }
            if !optional.is_empty() {
                self.publish(
                    id,
                    Phase::Starting,
                    "optional_rule_sets",
                    format!(
                        "Дополнительные списки ещё недоступны: {}",
                        optional.join(", ")
                    ),
                );
            }
        }
        cancelled(&self.epoch, attempt.epoch)?;
        if network::tun_adapter(TUN_NAME)?.is_some() {
            let _ = network::cleanup_stale_tuns();
            if network::tun_adapter(TUN_NAME)?.is_some() {
                return Err("Имя TUN уже занято".into());
            }
        }
        let mut entropy = [0u8; 32];
        getrandom::fill(&mut entropy).map_err(|e| format!("Случайный идентификатор: {e}"))?;
        let secret: String = entropy.iter().map(|byte| format!("{byte:02x}")).collect();
        let dns_socket =
            UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("Порт проверки DNS: {e}"))?;
        let dns_address = dns_socket.local_addr().map_err(|e| e.to_string())?;
        let probe = DnsProbe::new(dns_address, u16::from_be_bytes([entropy[12], entropy[13]]))?;
        let tun_mtu = network::detect_tun_mtu(TUN_NAME);

        let monitor = match parsed {
            ProxyConfig::SingBox(singbox_json) => {
                self.publish(id, Phase::Starting, "singbox_tun", String::new());
                let controller = TcpListener::bind("127.0.0.1:0")
                    .map_err(|e| format!("Порт контроллера: {e}"))?;
                let address = controller.local_addr().map_err(|e| e.to_string())?;
                let config = serde_json::from_str(&singbox_json)
                    .map_err(|e| format!("Конфиг sing-box: {e}"))?;
                drop(controller);
                drop(dns_socket);
                attempt.core_name = "sing-box";
                attempt.core = Some(singbox::spawn(
                    config,
                    id,
                    TUN_NAME,
                    tun_mtu,
                    &address.to_string(),
                    &secret,
                    dns_address.port(),
                    attempt.signals.clone(),
                )?);
                Monitor::ClashApi { address, secret }
            }
            ProxyConfig::Xray(xray_json) => {
                self.publish(id, Phase::Starting, "xray_tun", String::new());
                let config =
                    serde_json::from_str(&xray_json).map_err(|e| format!("Конфиг Xray: {e}"))?;
                drop(dns_socket);
                let connections = xray::ConnectionLog::default();
                attempt.core_name = "Xray";
                attempt.core = Some(xray::spawn(
                    config,
                    id,
                    TUN_NAME,
                    tun_mtu,
                    dns_address.port(),
                    probe.domain(),
                    attempt.signals.clone(),
                    connections.clone(),
                )?);
                Monitor::XrayEvents(connections)
            }
        };

        attempt.tun = Some((TUN_NAME.into(), None));
        attempt.activate_tun(&self.epoch, network::tun_adapter, || {
            self.publish(id, Phase::Starting, "dns_apply", String::new());
            network
                .apply_dns_leak_fix()
                .map_err(|e| format!("Применение настроек DNS: {e}"))
        })?;
        attempt.probe = Some(probe);
        let signals = attempt.signals.lock().unwrap();
        attempt.route_generation = signals.route_generation;
        attempt.last_tick = chrono::Utc::now();
        attempt.operational = true;
        self.shared.lock().unwrap().monitor = Some(monitor);
        Ok(())
    }

    fn stop(&mut self, reset: bool) -> Result<(), String> {
        self.pending_rules = None;
        let id = self.shared.lock().unwrap().status.session_id;
        self.publish(id, Phase::Stopping, "cleanup", String::new());
        let mut result = match &mut self.active {
            Some(active) => active.cleanup(self.network.as_ref().map_err(Clone::clone)),
            None => self.network().and_then(Network::restore_dns),
        };
        if result.is_ok() {
            self.active = None;
        }
        if reset && self.network.is_ok() {
            if let Err(error) = network::cleanup_stale_tuns() {
                log::warn!("Очистка устаревших TUN-адаптеров: {error}");
            }
            if let Err(error) = network::flush_dns() {
                result = match result {
                    Ok(()) => Err(error),
                    Err(first) => Err(format!("{first}\n{error}")),
                };
            }
        }
        match &result {
            Ok(()) => self.publish(id, Phase::Disconnected, "idle", String::new()),
            Err(error) => self.publish(id, Phase::Failed, "cleanup", error.clone()),
        }
        result
    }

    fn tick(&mut self) {
        let Some(active) = &mut self.active else {
            return;
        };
        if !active.operational || self.epoch.load(Ordering::Acquire) != active.epoch {
            return;
        }
        let id = active.id;
        if let Err(error) = active.check_cores() {
            let cleanup = self.stop(false);
            let detail = cleanup
                .err()
                .map_or_else(|| error.clone(), |cleanup| format!("{error}\n{cleanup}"));
            self.publish(id, Phase::Failed, "core_exit", detail);
            return;
        }
        let signals = active.signals.lock().unwrap().clone();
        let route_changed = signals.route_generation != active.route_generation;
        let now = chrono::Utc::now();
        if (now - active.last_tick).num_seconds() >= 15 {
            active.changed_route = true;
            active.probe_at = Instant::now();
            record(&self.shared, id, "resume_or_stall", None);
        }
        active.last_tick = now;
        if route_changed {
            active.route_generation = signals.route_generation;
            active.changed_route = true;
            active.retried = false;
            active.probe_at = Instant::now();
            record(
                &self.shared,
                id,
                if signals.route == Some(false) {
                    "route_lost"
                } else {
                    "route_changed"
                },
                None,
            );
        }
        if signals.route == Some(false) {
            self.degraded(id, "route_lost", "Основной сетевой маршрут недоступен");
            return;
        }
        if active.probe_at > Instant::now() {
            return;
        }
        active.probe_at = Instant::now() + HEALTH_INTERVAL;
        let (dns_id, success) = active.probe.as_mut().unwrap().check();
        record(
            &self.shared,
            id,
            if success { "dns_ok" } else { "dns_failed" },
            Some(dns_id),
        );
        if self.epoch.load(Ordering::Acquire) != active.epoch {
            return;
        }
        if success {
            active.failed_probes = 0;
            active.changed_route = false;
            active.retried = false;
            if self.shared.lock().unwrap().status.phase != Phase::Ready {
                self.publish(id, Phase::Ready, "verified_dns", String::new());
            }
        } else {
            active.failed_probes += 1;
            if active.changed_route && active.failed_probes >= 2 && !active.retried {
                let (url, rules, epoch) = (active.url.clone(), active.rules.clone(), active.epoch);
                record(&self.shared, id, "recovery_restart", None);
                let pending = self.pending_rules.take();
                self.start(url, rules, epoch, true);
                self.pending_rules = pending;
            } else if active.failed_probes >= 2
                || active.changed_route
                || self.shared.lock().unwrap().status.phase != Phase::Ready
            {
                self.degraded(id, "dns_probe", "Проверка DNS через прокси не прошла");
            } else {
                active.probe_at = Instant::now() + Duration::from_secs(3);
            }
        }
    }

    fn degraded(&self, id: u64, stage: &'static str, detail: &str) {
        if self.shared.lock().unwrap().status.phase != Phase::Degraded {
            self.publish(id, Phase::Degraded, stage, detail.into());
        }
    }

    fn publish(&self, id: u64, phase: Phase, stage: &'static str, detail: String) {
        let mut shared = self.shared.lock().unwrap();
        let status = Status {
            session_id: id,
            revision: shared.status.revision + 1,
            phase,
            stage,
            detail,
        };
        shared.status = status.clone();
        if matches!(phase, Phase::Stopping | Phase::Disconnected | Phase::Failed) {
            shared.monitor = None;
        }
        drop(shared);
        let level = match phase {
            Phase::Failed => log::Level::Error,
            Phase::Degraded => log::Level::Warn,
            _ => log::Level::Info,
        };
        if status.detail.is_empty() {
            log::log!(level, "[session={id}] {stage}");
        } else {
            log::log!(level, "[session={id}] {stage}: {}", status.detail);
        }
        record(&self.shared, id, stage, None);
        let _ = self.app.emit("session-status", status);
    }
}

impl Attempt {
    fn new(id: u64, url: String, rules: RoutingRules, epoch: u64, retried: bool) -> Self {
        Self {
            id,
            url,
            rules,
            epoch,
            core: None,
            core_name: "sing-box",
            signals: Signals::default(),
            tun: None,
            probe: None,
            route_generation: 0,
            changed_route: false,
            failed_probes: 0,
            retried,
            probe_at: Instant::now(),
            last_tick: chrono::Utc::now(),
            operational: false,
            restore_dns: false,
        }
    }

    fn activate_tun(
        &mut self,
        epoch: &AtomicU64,
        verify: impl FnOnce(&str) -> Result<Option<TunAdapter>, String>,
        apply_dns: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        wait_for_core(
            self.core.as_mut().unwrap(),
            &self.signals,
            epoch,
            self.epoch,
            Duration::from_secs(30),
            || true,
        )
        .map_err(|error| with_stage(&format!("Готовность TUN {}", self.core_name), error))?;
        log::info!(
            "[session={}] {} сообщил о готовности TUN",
            self.id,
            self.core_name
        );
        let (name, owned) = self.tun.as_mut().unwrap();
        *owned = Some(
            verify(name)?
                .ok_or_else(|| format!("{} готов, но интерфейс TUN отсутствует", self.core_name))?,
        );
        self.check_cores()?;
        cancelled(epoch, self.epoch)?;
        self.restore_dns = true;
        apply_dns()?;
        cancelled(epoch, self.epoch)?;
        self.check_cores()
    }

    fn check_cores(&mut self) -> Result<(), String> {
        if let Some(core) = &mut self.core {
            if let Err(error) = core.check_running() {
                return Err(self.signals.lock().unwrap().fatal.clone().unwrap_or(error));
            }
        }
        Ok(())
    }

    fn cleanup(&mut self, network: Result<&Network, String>) -> Result<(), String> {
        self.operational = false;
        let mut errors = Vec::new();
        if let Some((name, owned @ None)) = &mut self.tun {
            match network::tun_adapter(name) {
                Ok(adapter) => *owned = adapter,
                Err(error) => errors.push(error),
            }
        }
        if let Some(core) = &mut self.core {
            match core.stop() {
                Ok(()) => self.core = None,
                Err(error) => errors.push(error),
            }
        }
        if let Some((name, owned)) = self.tun.take() {
            if self.core.is_none() {
                if let Err(error) = network::release_tun(&name, owned.as_ref()) {
                    match network::tun_adapter(&name) {
                        Ok(None) => {
                            log::warn!("[session={}] TUN уже удалён ядром: {error}", self.id);
                        }
                        Ok(Some(_)) => {
                            self.tun = Some((name, owned));
                            errors.push(error);
                        }
                        Err(check_error) => {
                            self.tun = Some((name, owned));
                            errors.push(format!("{error}\n{check_error}"));
                        }
                    }
                }
            } else {
                self.tun = Some((name, owned));
            }
        }
        if self.restore_dns {
            match network.and_then(Network::restore_dns) {
                Ok(()) => self.restore_dns = false,
                Err(error) => errors.push(error),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("\n"))
        }
    }
}

fn record(shared: &Mutex<Shared>, id: u64, kind: &'static str, dns_id: Option<u16>) {
    let mut shared = shared.lock().unwrap();
    let mode = shared.mode.clone();
    if shared.diagnostics.len() >= 256 {
        shared.diagnostics.pop_front();
    }
    shared.diagnostics.push_back(Diagnostic {
        utc: chrono::Utc::now().to_rfc3339(),
        session_id: id,
        kind,
        dns_id,
        outbound: dns_id.map(|_| "remote-dns via proxy"),
        mode,
    });
}

fn cancelled(epoch: &AtomicU64, expected: u64) -> Result<(), String> {
    if epoch.load(Ordering::Acquire) == expected {
        Ok(())
    } else {
        Err(START_CANCELLED.into())
    }
}

fn with_stage(stage: &str, error: String) -> String {
    if error == START_CANCELLED {
        error
    } else {
        format!("{stage}: {error}")
    }
}

fn wait_for_core(
    core: &mut CoreProcess,
    signals: &Signals,
    epoch: &AtomicU64,
    expected: u64,
    timeout: Duration,
    ready: impl Fn() -> bool,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        cancelled(epoch, expected)?;
        let running = core.check_running();
        let state = signals.lock().unwrap().clone();
        if let Some(fatal) = state.fatal {
            return Err(fatal);
        }
        running?;
        if state.ready && ready() {
            return core.check_running();
        }
        if Instant::now() >= deadline {
            return Err(format!("таймаут через {} с", timeout.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

struct DnsProbe {
    domain: String,
    address: SocketAddr,
    packet: Vec<u8>,
    id: u16,
}

impl DnsProbe {
    fn new(address: SocketAddr, id: u16) -> Result<Self, String> {
        let domain =
            std::env::var("VLESSOK_DNS_PROBE_NAME").unwrap_or_else(|_| "example.com".into());
        let name = domain.trim_end_matches('.');
        if name.len() > 253 {
            return Err("Проверка DNS: слишком длинное имя".into());
        }
        let mut packet = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            if label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            {
                return Err("Проверка DNS: некорректное имя".into());
            }
            packet.push(label.len() as u8);
            packet.extend(label.bytes());
        }
        packet.extend([0, 0, 1, 0, 1]); // root, A, IN
        Ok(Self {
            domain: name.to_owned(),
            address,
            packet,
            id,
        })
    }

    fn domain(&self) -> &str {
        &self.domain
    }

    fn check(&mut self) -> (u16, bool) {
        self.id = self.id.wrapping_add(1);
        let id = self.id.to_be_bytes();
        self.packet[..2].copy_from_slice(&id);
        let exchange = || -> std::io::Result<bool> {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
            socket.connect(self.address)?;
            socket.send(&self.packet)?;
            let mut answer = [0; 4096];
            let len = socket.recv(&mut answer)?;
            Ok(len > self.packet.len()
                && answer[..2] == id
                && answer[2] & 0x82 == 0x80
                && answer[3] & 0x0f == 0
                && u16::from_be_bytes([answer[6], answer[7]]) > 0)
        };
        (self.id, exchange().unwrap_or(false))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::path::Path;

    fn fake_core(id: u64, script: &str, signals: Signals) -> CoreProcess {
        let command = format!("& {{ {script} }} #");
        CoreProcess::spawn(
            "fixture",
            Path::new("powershell.exe"),
            &["-NoProfile", "-NonInteractive", "-Command", &command],
            r#"{"fixture":true}"#,
            id,
            move |line| singbox::observe_line(line, &signals),
        )
        .unwrap()
    }

    #[test]
    fn delayed_tun_failure_never_changes_dns_and_retry_activates_once() {
        let epoch = AtomicU64::new(0);
        let calls = Cell::new(0);
        let dir = tempfile::tempdir().unwrap();
        let network = Network::open(dir.path()).unwrap();

        let mut first = Attempt::new(1, String::new(), RoutingRules::default(), 0, false);
        first.core = Some(fake_core(1, "Start-Sleep -Seconds 15; Write-Output 'FATAL configure tun interface: fixture'; exit 1", first.signals.clone()));
        let core_config = first.core.as_ref().unwrap().config_path();
        assert!(core_config.is_file());
        std::thread::sleep(Duration::from_millis(100));
        assert!(!first.signals.lock().unwrap().ready);
        assert!(first.core.as_mut().unwrap().check_running().is_ok());
        let error = first
            .activate_tun(
                &epoch,
                |_| panic!("TUN verification before readiness"),
                || {
                    calls.set(calls.get() + 1);
                    Ok(())
                },
            )
            .unwrap_err();
        assert!(
            error.contains("Готовность TUN sing-box") && error.contains("configure tun interface")
        );
        assert_eq!(calls.get(), 0);
        first.cleanup(Ok(&network)).unwrap();
        assert!(first.core.is_none());
        assert!(!core_config.exists());

        let mut second = Attempt::new(2, String::new(), RoutingRules::default(), 0, false);
        second.core = Some(fake_core(
            2,
            "Write-Output 'INFO sing-box started (0.01s)'; Start-Sleep -Seconds 60",
            second.signals.clone(),
        ));
        second.tun = Some(("fixture".into(), None));
        let owned =
            serde_json::from_str::<TunAdapter>(r#"{"InterfaceGuid":"fixture","PnPDeviceID":null}"#)
                .unwrap();
        second
            .activate_tun(
                &epoch,
                |_| Ok(Some(owned)),
                || {
                    calls.set(calls.get() + 1);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(calls.get(), 1);
        second.tun = None;
        second.cleanup(Ok(&network)).unwrap();
    }

    #[test]
    fn cancelled_start_never_confirms_tun() {
        let epoch = AtomicU64::new(1);
        let mut attempt = Attempt::new(1, String::new(), RoutingRules::default(), 0, false);
        attempt.core = Some(fake_core(
            1,
            "Start-Sleep -Seconds 30",
            attempt.signals.clone(),
        ));
        let error = attempt
            .activate_tun(
                &epoch,
                |_| panic!("TUN verification after cancellation"),
                || panic!("DNS change after cancellation"),
            )
            .unwrap_err();
        assert_eq!(error, START_CANCELLED);
        attempt.core.as_mut().unwrap().stop().unwrap();
    }
}
