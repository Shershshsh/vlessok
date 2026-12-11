use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Deserialize, Serialize)]
enum DnsSetting {
    SmartNameResolution,
    ParallelQueries,
}

impl DnsSetting {
    fn registry_value(self) -> (&'static str, &'static str) {
        match self {
            Self::SmartNameResolution => (
                "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
                "DisableSmartNameResolution",
            ),
            Self::ParallelQueries => (
                "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
                "DisableParallelAandAAAA",
            ),
        }
    }

    fn run(self, action: &str) -> Result<String, String> {
        let (key, name) = self.registry_value();
        powershell(
            name,
            r#"
            $hive = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
            $action = $env:VLESSOK_DNS_ACTION
            $key = $hive.OpenSubKey($env:VLESSOK_DNS_KEY, $action -ne 'inspect')
            $name = $env:VLESSOK_DNS_NAME
            if ($null -eq $key) {
                if ($action -eq 'apply') { throw 'Registry key disappeared' }
                return
            }
            try {
                $exists = $key.GetValueNames() -contains $name
                if ($action -eq 'inspect') {
                    if (!$exists) { 'absent' }
                } elseif ($action -eq 'apply') {
                    if ($exists) { 'configured'; return }
                    $key.SetValue($name, 1, 'DWord')
                    if ($key.GetValueKind($name) -ne 'DWord' -or $key.GetValue($name) -ne 1) {
                        throw 'New value could not be verified'
                    }
                } elseif ($exists -and $key.GetValueKind($name) -eq 'DWord' -and $key.GetValue($name) -eq 1) {
                    $key.DeleteValue($name)
                    if ($key.GetValueNames() -contains $name) { throw 'Restoration could not be verified' }
                }
            } finally { $key.Dispose(); $hive.Dispose() }
            "#,
            &[
                ("VLESSOK_DNS_KEY", key),
                ("VLESSOK_DNS_NAME", name),
                ("VLESSOK_DNS_ACTION", action),
            ],
        )
    }
}

pub struct Network {
    journal: PathBuf,
    _lock: File,
}

impl Network {
    pub fn open(dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("Каталог данных: {e}"))?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("network.lock"))
            .map_err(|e| format!("Блокировка сетевой сессии: {e}"))?;
        lock.try_lock()
            .map_err(|e| format!("Блокировка сетевой сессии: {e}"))?;
        Ok(Self {
            journal: dir.join("dns-restore.json"),
            _lock: lock,
        })
    }

    pub fn apply_dns_leak_fix(&self) -> Result<(), String> {
        for setting in [DnsSetting::SmartNameResolution, DnsSetting::ParallelQueries] {
            if setting.run("inspect")? != "absent" {
                continue;
            }
            // Write intent before touching Windows so a crash can be recovered on the next launch.
            let mut pending = self.pending()?;
            pending.push(setting);
            self.save_pending(&pending)?;
            if setting.run("apply")? == "configured" {
                pending.pop();
                self.save_pending(&pending)?;
            }
        }
        Ok(())
    }

    pub fn restore_dns(&self) -> Result<(), String> {
        let pending = self.pending()?;
        let mut errors = Vec::new();
        let mut retry = Vec::new();
        for setting in pending.into_iter().rev() {
            if let Err(error) = setting.run("restore") {
                errors.push(error);
                retry.push(setting);
            }
        }
        if let Err(error) = self.save_pending(&retry) {
            errors.push(error);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("\n"))
        }
    }

    fn pending(&self) -> Result<Vec<DnsSetting>, String> {
        match std::fs::read(&self.journal) {
            Ok(data) => {
                serde_json::from_slice(&data).map_err(|e| format!("Журнал восстановления DNS: {e}"))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("Чтение журнала восстановления DNS: {e}")),
        }
    }

    fn save_pending(&self, pending: &[DnsSetting]) -> Result<(), String> {
        let save = || -> std::io::Result<()> {
            if pending.is_empty() {
                return match std::fs::remove_file(&self.journal) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    result => result,
                };
            }
            let mut file = tempfile::NamedTempFile::new_in(self.journal.parent().unwrap())?;
            file.write_all(&serde_json::to_vec(pending)?)?;
            file.as_file().sync_all()?;
            file.persist(&self.journal)?;
            Ok(())
        };
        save().map_err(|e| format!("Запись журнала восстановления DNS: {e}"))
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TunAdapter {
    interface_guid: String,
    #[serde(rename = "PnPDeviceID")]
    pnp_device_id: Option<String>,
}

pub fn tun_adapter(name: &str) -> Result<Option<TunAdapter>, String> {
    let adapter = powershell(
        "Проверка TUN",
        r#"
        $adapter = Get-NetAdapter -IncludeHidden | Where-Object Name -eq $env:VLESSOK_TUN_NAME
        if ($adapter) {
            $adapter | Select-Object @{n='InterfaceGuid';e={[string]$_.InterfaceGuid}}, PnPDeviceID |
                ConvertTo-Json -Compress
        }
        "#,
        &[("VLESSOK_TUN_NAME", name)],
    )?;
    if adapter.is_empty() {
        return Ok(None);
    }
    serde_json::from_str(&adapter)
        .map(Some)
        .map_err(|e| format!("Идентификатор TUN: {e}"))
}

fn remove_pnp_device(device: &str) -> Result<(), String> {
    powershell(
        "Освобождение TUN",
        r#"
        $id = $env:VLESSOK_TUN_DEVICE
        $dev = Get-PnpDevice -InstanceId $id -ErrorAction SilentlyContinue
        if ($dev) {
            & "$env:SystemRoot\System32\pnputil.exe" /remove-device $id | Out-Null
            $code = $LASTEXITCODE
            if ($code -ne 0 -and (Get-PnpDevice -InstanceId $id -ErrorAction SilentlyContinue)) {
                throw "PnPUtil exit $code"
            }
        }
        exit 0
        "#,
        &[("VLESSOK_TUN_DEVICE", device)],
    )
    .map(|_| ())
}

pub fn release_tun(name: &str, owned: Option<&TunAdapter>) -> Result<(), String> {
    if let Some(device) = owned.and_then(|adapter| adapter.pnp_device_id.as_deref()) {
        remove_pnp_device(device)?;
    }
    let Some(current) = tun_adapter(name)? else {
        return Ok(());
    };
    let device = owned
        .filter(|owned| owned.interface_guid == current.interface_guid)
        .and_then(|owned| owned.pnp_device_id.as_ref())
        .filter(|device| current.pnp_device_id.as_ref() == Some(device));
    if let Some(device) = device {
        remove_pnp_device(device)?;
        if tun_adapter(name)?.is_none() {
            return Ok(());
        }
    }
    Err(format!(
        "Проверка очистки TUN: адаптер {name} ещё присутствует"
    ))
}

pub fn cleanup_stale_tuns() -> Result<usize, String> {
    let output = powershell(
        "Очистка устаревших TUN",
        r#"
        $devices = @(Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | Where-Object {
            $_.Status -eq 'Unknown' -and
            $_.InstanceId -like 'SWD\WINTUN\*' -and
            ($_.FriendlyName -eq 'sing-tun Tunnel' -or $_.FriendlyName -eq 'vlessok Tunnel')
        })
        $removed = 0
        foreach ($dev in $devices) {
            & "$env:SystemRoot\System32\pnputil.exe" /remove-device $dev.InstanceId | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $removed++
            }
        }
        $removed
        "#,
        &[],
    )?;
    Ok(output.trim().parse::<usize>().unwrap_or(0))
}

pub const DEFAULT_TUN_MTU: u32 = 1400;
const MIN_TUN_MTU: u32 = 1280;
const MAX_TUN_MTU: u32 = 1420;
const TUN_MTU_OVERHEAD: u32 = 100;

pub fn compute_tun_mtu(physical_mtu: Option<u32>) -> u32 {
    match physical_mtu {
        Some(mtu) if mtu >= MIN_TUN_MTU => mtu
            .saturating_sub(TUN_MTU_OVERHEAD)
            .clamp(MIN_TUN_MTU, MAX_TUN_MTU),
        _ => DEFAULT_TUN_MTU,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PhysicalRoute {
    pub alias: String,
    pub interface_index: u32,
    pub address: String,
}

pub fn physical_route(exclude_tun: &str) -> Result<Option<PhysicalRoute>, String> {
    let raw = powershell(
        "Определение физического интерфейса",
        r#"
        $exclude = $env:VLESSOK_EXCLUDE_TUN
        $routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceAlias -ne $exclude -and $_.InterfaceAlias -notlike 'vlessok-tun*' } |
            Sort-Object { $_.RouteMetric + $_.InterfaceMetric }
        foreach ($r in $routes) {
            $ipif = Get-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
            if ($ipif -and $ipif.ConnectionState -eq 'Connected') {
                $ip = Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                    Where-Object { $_.IPAddress -notlike '169.254.*' } |
                    Select-Object -First 1
                if ($ip -and $ip.IPAddress) {
                    @{
                        Alias = [string]$r.InterfaceAlias
                        InterfaceIndex = [uint32]$r.InterfaceIndex
                        Address = [string]$ip.IPAddress
                    } | ConvertTo-Json -Compress
                    break
                }
            }
        }
        exit 0
        "#,
        &[("VLESSOK_EXCLUDE_TUN", exclude_tun)],
    )?;
    if raw.is_empty() {
        return Ok(None);
    }
    serde_json::from_str(&raw)
        .map(Some)
        .map_err(|e| format!("Физический интерфейс: {e}"))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InterfaceMtu {
    alias: String,
    mtu: u32,
}

pub fn detect_tun_mtu(exclude_tun: &str) -> u32 {
    let result = powershell(
        "Определение MTU",
        r#"
        $exclude = $env:VLESSOK_EXCLUDE_TUN
        $routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceAlias -ne $exclude -and $_.InterfaceAlias -notlike 'vlessok-tun*' } |
            Sort-Object { $_.RouteMetric + $_.InterfaceMetric }
        foreach ($r in $routes) {
            $ipif = Get-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
            if ($ipif -and $ipif.ConnectionState -eq 'Connected' -and $ipif.NlMtu -gt 0) {
                @{ Alias = [string]$r.InterfaceAlias; Mtu = [uint32]$ipif.NlMtu } | ConvertTo-Json -Compress
                break
            }
        }
        "#,
        &[("VLESSOK_EXCLUDE_TUN", exclude_tun)],
    );
    match result {
        Ok(raw) if !raw.is_empty() => match serde_json::from_str::<InterfaceMtu>(&raw) {
            Ok(info) => {
                let tun_mtu = compute_tun_mtu(Some(info.mtu));
                log::info!(
                    "Автовыбор MTU: интерфейс '{}' (MTU {}) → TUN MTU {}",
                    info.alias,
                    info.mtu,
                    tun_mtu
                );
                tun_mtu
            }
            Err(error) => {
                log::warn!("Автовыбор MTU: не удалось разобрать ответ ({error}), используется {DEFAULT_TUN_MTU}");
                DEFAULT_TUN_MTU
            }
        },
        Ok(_) => {
            log::info!("Автовыбор MTU: активный маршрут по умолчанию не найден, используется {DEFAULT_TUN_MTU}");
            DEFAULT_TUN_MTU
        }
        Err(error) => {
            log::warn!("Автовыбор MTU: {error}, используется {DEFAULT_TUN_MTU}");
            DEFAULT_TUN_MTU
        }
    }
}

pub fn flush_dns() -> Result<(), String> {
    powershell("Очистка DNS-кэша", "Clear-DnsClientCache", &[]).map(|_| ())
}

type PipeReader = std::thread::JoinHandle<std::io::Result<Vec<u8>>>;

fn drain_pipe(mut pipe: impl Read + Send + 'static) -> PipeReader {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes)?;
        Ok(bytes)
    })
}

fn powershell(step: &str, script: &str, env: &[(&str, &str)]) -> Result<String, String> {
    let script = format!(
        "$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {script}"
    );
    let system_root = std::env::var_os("SystemRoot").ok_or("Каталог Windows не определён")?;
    let mut command = std::process::Command::new(
        PathBuf::from(system_root).join("System32/WindowsPowerShell/v1.0/powershell.exe"),
    );
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child = command
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .envs(env.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{step}: {e}"))?;
    // PowerShell может заполнить любой из каналов и заблокироваться до завершения.
    let stdout = drain_pipe(child.stdout.take().unwrap());
    let stderr = drain_pipe(child.stderr.take().unwrap());
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| format!("{step}: {e}"))? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{step}: PowerShell не завершился за 20 с"));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let collect = |reader: PipeReader| -> Result<String, String> {
        let bytes = reader
            .join()
            .map_err(|_| format!("{step}: сбой чтения вывода PowerShell"))?
            .map_err(|e| format!("{step}: {e}"))?;
        Ok(String::from_utf8_lossy(&bytes).trim().to_owned())
    };
    let stdout = collect(stdout)?;
    let stderr = collect(stderr)?;
    if !status.success() {
        if !stderr.is_empty() {
            return Err(format!("{step}: {stderr}"));
        }
        let code = status
            .code()
            .map_or_else(|| "unknown".to_owned(), |code| code.to_string());
        let detail = if stdout.is_empty() {
            format!("PowerShell завершился с кодом {code}")
        } else {
            format!("PowerShell завершился с кодом {code}; {stdout}")
        };
        return Err(format!("{step}: {detail}"));
    }
    Ok(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_windows_adapter_identity() {
        let json = r#"{"InterfaceGuid":"fixture","PnPDeviceID":"ROOT\\NET\\0001"}"#;
        let adapter: TunAdapter = serde_json::from_str(json).unwrap();
        assert_eq!(adapter.interface_guid, "fixture");
        assert_eq!(adapter.pnp_device_id.as_deref(), Some(r"ROOT\NET\0001"));
    }

    #[test]
    fn computes_tun_mtu_with_overhead_and_bounds() {
        assert_eq!(compute_tun_mtu(Some(1500)), 1400);
        assert_eq!(compute_tun_mtu(Some(1492)), 1392);
        assert_eq!(compute_tun_mtu(Some(1480)), 1380);
        assert_eq!(compute_tun_mtu(Some(1400)), 1300);
        assert_eq!(compute_tun_mtu(Some(1300)), 1280);
        assert_eq!(compute_tun_mtu(Some(9000)), 1420);
        assert_eq!(compute_tun_mtu(Some(0)), 1400);
        assert_eq!(compute_tun_mtu(None), 1400);
    }

    #[cfg(windows)]
    #[test]
    fn release_tun_treats_missing_device_as_released() {
        let adapter = TunAdapter {
            interface_guid: "{00000000-0000-0000-0000-000000000001}".into(),
            pnp_device_id: Some(r"SWD\WINTUN\{00000000-0000-0000-0000-000000000000}".into()),
        };
        release_tun("vlessok-test-missing", Some(&adapter)).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn powershell_drains_both_pipes_before_exit() {
        let script = "[Console]::Error.Write('e' * 131072); [Console]::Write('x' * 131072)";
        let output = powershell("test-step", script, &[]).unwrap();
        assert_eq!(output, "x".repeat(131072));
    }

    #[cfg(windows)]
    #[test]
    fn powershell_non_zero_exit_without_stderr_reports_exit_code() {
        let error = powershell("test-step", "exit 3", &[]).unwrap_err();
        assert!(error.contains("test-step"), "unexpected error: {error}");
        assert!(error.contains('3'), "unexpected error: {error}");
    }
}
