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

#[derive(Clone, Copy, PartialEq, Eq)]
enum DnsAction {
    Inspect,
    Apply,
    Restore,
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

    #[cfg(windows)]
    fn run(self, action: DnsAction) -> Result<String, String> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
        use windows::Win32::System::Registry::{
            RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
            HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD,
            REG_VALUE_TYPE,
        };

        struct KeyGuard(HKEY);
        impl Drop for KeyGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }

        fn to_wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }

        fn query_dword_is_one(hkey: HKEY, name: &[u16]) -> Result<Option<bool>, String> {
            let mut val_type = REG_VALUE_TYPE::default();
            let mut buf = [0u8; 4];
            let mut len = buf.len() as u32;
            let err = unsafe {
                RegQueryValueExW(
                    hkey,
                    PCWSTR(name.as_ptr()),
                    None,
                    Some(&mut val_type),
                    Some(buf.as_mut_ptr()),
                    Some(&mut len),
                )
            };
            if err == ERROR_FILE_NOT_FOUND {
                Ok(None)
            } else if err == ERROR_MORE_DATA {
                Ok(Some(false))
            } else if err == ERROR_SUCCESS {
                Ok(Some(
                    val_type == REG_DWORD && len == 4 && u32::from_le_bytes(buf) == 1,
                ))
            } else {
                Err(format!("Ошибка чтения реестра ({}): {}", err.0, err.to_hresult().message()))
            }
        }

        let (key, name) = self.registry_value();
        let key_w = to_wide(key);
        let name_w = to_wide(name);
        let access = if action == DnsAction::Inspect {
            KEY_QUERY_VALUE | KEY_WOW64_64KEY
        } else {
            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY
        };
        let mut hkey = HKEY::default();
        let open_err = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(key_w.as_ptr()),
                0,
                access,
                &mut hkey,
            )
        };
        if open_err == ERROR_FILE_NOT_FOUND {
            if action == DnsAction::Apply {
                return Err(format!("{name}: Registry key disappeared"));
            }
            if action == DnsAction::Inspect {
                log::warn!("Ключ реестра отсутствует, параметр DNS пропущен: {name}");
            }
            return Ok(String::new());
        }
        if open_err != ERROR_SUCCESS {
            return Err(format!(
                "{name}: открытие ключа реестра ({}): {}",
                open_err.0,
                open_err.to_hresult().message()
            ));
        }
        let _guard = KeyGuard(hkey);

        let state = query_dword_is_one(hkey, &name_w).map_err(|e| format!("{name}: {e}"))?;
        match action {
            DnsAction::Inspect => Ok(if state.is_none() {
                "absent".into()
            } else {
                String::new()
            }),
            DnsAction::Apply => {
                if state.is_some() {
                    return Ok("configured".into());
                }
                let data = 1u32.to_le_bytes();
                let set_err = unsafe {
                    RegSetValueExW(hkey, PCWSTR(name_w.as_ptr()), 0, REG_DWORD, Some(&data))
                };
                if set_err != ERROR_SUCCESS {
                    return Err(format!(
                        "{name}: запись в реестр ({}): {}",
                        set_err.0,
                        set_err.to_hresult().message()
                    ));
                }
                if query_dword_is_one(hkey, &name_w).map_err(|e| format!("{name}: {e}"))?
                    != Some(true)
                {
                    return Err(format!("{name}: New value could not be verified"));
                }
                Ok(String::new())
            }
            DnsAction::Restore => {
                if state == Some(true) {
                    let del_err = unsafe { RegDeleteValueW(hkey, PCWSTR(name_w.as_ptr())) };
                    if del_err != ERROR_SUCCESS && del_err != ERROR_FILE_NOT_FOUND {
                        return Err(format!(
                            "{name}: удаление из реестра ({}): {}",
                            del_err.0,
                            del_err.to_hresult().message()
                        ));
                    }
                    if query_dword_is_one(hkey, &name_w)
                        .map_err(|e| format!("{name}: {e}"))?
                        .is_some()
                    {
                        return Err(format!("{name}: Restoration could not be verified"));
                    }
                }
                Ok(String::new())
            }
        }
    }

    #[cfg(not(windows))]
    fn run(self, _action: DnsAction) -> Result<String, String> {
        Ok(String::new())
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
            if setting.run(DnsAction::Inspect)? != "absent" {
                continue;
            }
            // Write intent before touching Windows so a crash can be recovered on the next launch.
            let mut pending = self.pending()?;
            pending.push(setting);
            self.save_pending(&pending)?;
            if setting.run(DnsAction::Apply)? == "configured" {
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
            if let Err(error) = setting.run(DnsAction::Restore) {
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
        $adapters = @(Get-NetAdapter -IncludeHidden | Where-Object Name -eq $env:VLESSOK_TUN_NAME)
        if ($adapters.Count -gt 1) {
            throw "Найдено несколько адаптеров с именем $($env:VLESSOK_TUN_NAME): $($adapters.Count)"
        }
        if ($adapters.Count -eq 1) {
            $adapters[0] | Select-Object @{n='InterfaceGuid';e={[string]$_.InterfaceGuid}}, PnPDeviceID |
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

#[derive(Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct NetworkSnapshot {
    pub tun: Option<TunAdapter>,
    pub route: Option<InterfaceMtu>,
}

pub fn inspect_network(name: &str) -> Result<NetworkSnapshot, String> {
    let raw = powershell(
        "Проверка сети и TUN",
        r#"
        $tunName = $env:VLESSOK_TUN_NAME
        $tun = $null
        $adapters = @(Get-NetAdapter -IncludeHidden | Where-Object Name -eq $tunName)
        if ($adapters.Count -gt 1) {
            throw "Найдено несколько адаптеров с именем ${tunName}: $($adapters.Count)"
        }
        if ($adapters.Count -eq 1) {
            $tun = $adapters[0] | Select-Object @{n='InterfaceGuid';e={[string]$_.InterfaceGuid}}, PnPDeviceID
        }
        $route = $null
        try {
            $routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object { $_.InterfaceAlias -ne $tunName -and $_.InterfaceAlias -notlike 'vlessok-tun*' } |
                Sort-Object { $_.RouteMetric + $_.InterfaceMetric }
            foreach ($r in $routes) {
                $ipif = Get-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                    Select-Object -First 1
                if ($ipif -and $ipif.ConnectionState -eq 'Connected' -and $ipif.NlMtu -gt 0) {
                    $route = @{ Alias = [string]$r.InterfaceAlias; Mtu = [uint32]$ipif.NlMtu }
                    break
                }
            }
        } catch {
            $route = $null
        }
        @{ Tun = $tun; Route = $route } | ConvertTo-Json -Compress -Depth 4
        "#,
        &[("VLESSOK_TUN_NAME", name)],
    )?;
    serde_json::from_str(&raw).map_err(|e| format!("Проверка сети и TUN: {e}"))
}

pub fn resolve_tun_mtu(route: Option<&InterfaceMtu>) -> u32 {
    match route {
        Some(info) => {
            let tun_mtu = compute_tun_mtu(Some(info.mtu));
            log::info!(
                "Автовыбор MTU: интерфейс '{}' (MTU {}) → TUN MTU {}",
                info.alias,
                info.mtu,
                tun_mtu
            );
            tun_mtu
        }
        None => {
            log::info!("Автовыбор MTU: активный маршрут по умолчанию не найден, используется {DEFAULT_TUN_MTU}");
            DEFAULT_TUN_MTU
        }
    }
}

pub fn release_tun(name: &str, owned: Option<&TunAdapter>) -> Result<(), String> {
    let owned_device = owned
        .and_then(|adapter| adapter.pnp_device_id.as_deref())
        .unwrap_or("");
    let owned_guid = owned.map(|adapter| adapter.interface_guid.as_str()).unwrap_or("");
    let raw = powershell(
        "Освобождение TUN",
        r#"
        $name = $env:VLESSOK_TUN_NAME
        $ownedDevice = $env:VLESSOK_TUN_DEVICE
        $ownedGuid = $env:VLESSOK_TUN_GUID
        function Test-IsOwnedWintun([string]$id) {
            return $id -and ($id -like 'SWD\WINTUN\*')
        }
        function Remove-VerifiedDevice([string]$id, [bool]$requireUnknown) {
            if (!(Test-IsOwnedWintun $id)) { return $false }
            $dev = Get-PnpDevice -InstanceId $id -Class Net -ErrorAction SilentlyContinue
            if (!$dev) { return $false }
            if ($requireUnknown -and $dev.Status -ne 'Unknown') { return $false }
            & "$env:SystemRoot\System32\pnputil.exe" /remove-device $id | Out-Null
            $code = $LASTEXITCODE
            if ($code -ne 0 -and (Get-PnpDevice -InstanceId $id -ErrorAction SilentlyContinue)) {
                throw "PnPUtil exit $code"
            }
            return $true
        }
        $adapters = @(Get-NetAdapter -IncludeHidden | Where-Object Name -eq $name)
        if ($adapters.Count -gt 1) {
            'ambiguous'
            return
        }
        if ($adapters.Count -eq 1) {
            $adapter = $adapters[0]
            if ($ownedGuid -and (Test-IsOwnedWintun $ownedDevice) -and
                ([string]$adapter.InterfaceGuid -eq $ownedGuid) -and
                ([string]$adapter.PnPDeviceID -eq $ownedDevice)) {
                Remove-VerifiedDevice $ownedDevice $false | Out-Null
                for ($i = 0; $i -lt 10; $i++) {
                    $adapters = @(Get-NetAdapter -IncludeHidden | Where-Object Name -eq $name)
                    if ($adapters.Count -eq 0) { break }
                    Start-Sleep -Milliseconds 150
                }
            }
            if ($adapters.Count -eq 0) { 'gone' }
            elseif ($adapters.Count -gt 1) { 'ambiguous' }
            else { 'present' }
            return
        }
        # Адаптер уже исчез из Get-NetAdapter; убираем только точно совпадающее Unknown PnP-устройство Wintun.
        if ($ownedGuid -and (Test-IsOwnedWintun $ownedDevice)) {
            Remove-VerifiedDevice $ownedDevice $true | Out-Null
        }
        'gone'
        "#,
        &[
            ("VLESSOK_TUN_NAME", name),
            ("VLESSOK_TUN_DEVICE", owned_device),
            ("VLESSOK_TUN_GUID", owned_guid),
        ],
    )?;
    match raw.as_str() {
        "gone" => Ok(()),
        "ambiguous" => Err(format!(
            "Проверка очистки TUN: найдено несколько адаптеров с именем {name}"
        )),
        _ => Err(format!(
            "Проверка очистки TUN: адаптер {name} ещё присутствует"
        )),
    }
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

#[derive(Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct InterfaceMtu {
    alias: String,
    mtu: u32,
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
        // После Ctrl+Break и FreeConsole у GUI может остаться недействительный stdin.
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{step}: запуск PowerShell: {e}"))?;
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
    fn powershell_after_console_detach() {
        // Isolate process-wide stdin changes from other parallel tests.
        const CHILD: &str = "VLESSOK_TEST_DETACHED_STDIN";
        if std::env::var_os(CHILD).is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "network::tests::powershell_after_console_detach"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stdout)
            );
            return;
        }
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Console::{SetStdHandle, STD_INPUT_HANDLE};
        // FreeConsole can leave a non-null, closed stdin handle in a GUI process.
        unsafe { SetStdHandle(STD_INPUT_HANDLE, HANDLE(0x7fff_fffc as *mut _)).unwrap() };
        for _ in 0..2 {
            assert_eq!(powershell("TUN", "'ok'", &[]).unwrap(), "ok");
        }
    }

    #[cfg(windows)]
    #[test]
    fn powershell_drains_both_pipes_before_exit() {
        let script = "[Console]::Error.Write('e' * 131072); [Console]::Write('x' * 131072)";
        let output = powershell("test-step", script, &[]).unwrap();
        assert_eq!(output, "x".repeat(131072));
    }

    #[test]
    fn parses_network_snapshot_with_and_without_tun() {
        let empty: NetworkSnapshot = serde_json::from_str(r#"{"Tun":null,"Route":null}"#).unwrap();
        assert!(empty.tun.is_none());
        assert_eq!(resolve_tun_mtu(empty.route.as_ref()), DEFAULT_TUN_MTU);

        let full: NetworkSnapshot = serde_json::from_str(
            r#"{"Tun":{"InterfaceGuid":"g1","PnPDeviceID":"d1"},"Route":{"Alias":"Ethernet","Mtu":1492}}"#,
        )
        .unwrap();
        assert_eq!(full.tun.as_ref().unwrap().interface_guid, "g1");
        assert_eq!(resolve_tun_mtu(full.route.as_ref()), 1392);
    }

    #[cfg(windows)]
    #[test]
    fn dns_registry_inspect_does_not_spawn_or_fail() {
        let _ = DnsSetting::SmartNameResolution.run(DnsAction::Inspect).unwrap();
        let _ = DnsSetting::ParallelQueries.run(DnsAction::Inspect).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn powershell_non_zero_exit_without_stderr_reports_exit_code() {
        let error = powershell("test-step", "exit 3", &[]).unwrap_err();
        assert!(error.contains("test-step"), "unexpected error: {error}");
        assert!(error.contains('3'), "unexpected error: {error}");
    }
}
