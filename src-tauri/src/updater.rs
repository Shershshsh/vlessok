use crate::{wait_for_cleanup, AppState, SessionService};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tauri::{utils::config::BundleType, AppHandle, Emitter, Manager};
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};

const LATEST: &str = "https://api.github.com/repos/Shershshsh/vlessok/releases/latest";
const DOWNLOADS: &str = "https://github.com/Shershshsh/vlessok/releases/download";
const CURRENT: &str = env!("CARGO_PKG_VERSION");
const MAX_SIZE: u64 = 128 * 1024 * 1024;

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    state: String,
    size: u64,
    digest: Option<String>,
}

struct Update {
    version: String,
    asset: Asset,
    msi: bool,
}

impl Release {
    fn select(self, current: &str, msi: bool) -> Result<Option<Update>, String> {
        if self.draft || self.prerelease {
            return Ok(None);
        }
        let version = self
            .tag_name
            .strip_prefix('v')
            .and_then(|v| Version::parse(v).ok())
            .ok_or("Некорректная версия релиза GitHub")?;
        if !version.pre.is_empty()
            || !version.build.is_empty()
            || version <= Version::parse(current).map_err(|e| e.to_string())?
        {
            return Ok(None);
        }
        let suffix = if msi { "_en-US.msi" } else { "-setup.exe" };
        let name = format!("vlessok_{version}_x64{suffix}");
        let asset = self
            .assets
            .into_iter()
            .find(|a| a.name == name && a.state == "uploaded")
            .ok_or("GitHub ещё не опубликовал установщик. Проверьте позже.")?;
        let hash = asset
            .digest
            .as_deref()
            .and_then(|d| d.strip_prefix("sha256:"))
            .unwrap_or("");
        if !(1..=MAX_SIZE).contains(&asset.size)
            || hash.len() != 64
            || !hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("Не удалось проверить данные установщика на GitHub".into());
        }
        Ok(Some(Update {
            version: version.to_string(),
            asset,
            msi,
        }))
    }
}

fn request(url: &str, timeout: u64, redirects: u32) -> Result<ureq::Response, String> {
    let response = ureq::AgentBuilder::new()
        .https_only(true)
        .redirects(redirects)
        .timeout(Duration::from_secs(timeout))
        .user_agent(concat!("vlessok/", env!("CARGO_PKG_VERSION")))
        .build()
        .get(url)
        .call()
        .map_err(|err| match err {
            ureq::Error::Status(code, _) => format!("GitHub вернул HTTP {code}. Попробуйте позже."),
            _ => "Не удалось связаться с GitHub. Проверьте подключение.".into(),
        })?;
    if response.status() != 200 {
        return Err("Неожиданный ответ GitHub".into());
    }
    Ok(response)
}

fn latest(current: &str, msi: bool) -> Result<Option<Update>, String> {
    let response = request(LATEST, 15, 0)?;
    let release: Release = serde_json::from_reader(response.into_reader().take(1024 * 1024))
        .map_err(|_| "Неверный формат ответа GitHub")?;
    release.select(current, msi)
}

fn is_msi() -> bool {
    matches!(tauri::utils::platform::bundle_type(), Some(BundleType::Msi))
}

#[tauri::command]
pub async fn check_update() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        Ok(latest(CURRENT, is_msi())?.map(|update| update.version))
    })
    .await
    .map_err(|e| e.to_string())?
}

impl Update {
    fn download(&self, mut output: impl Write, progress: impl Fn(u64)) -> Result<(), String> {
        // Never take a URL or an installer path from the webview or release notes.
        let url = format!("{DOWNLOADS}/v{}/{}", self.version, self.asset.name);
        let response = request(&url, 300, 5)?;
        self.verify_stream(response.into_reader(), &mut output, progress)
    }

    fn verify_stream(
        &self,
        mut input: impl Read,
        mut output: impl Write,
        progress: impl Fn(u64),
    ) -> Result<(), String> {
        let mut hash = Sha256::new();
        let mut total = 0;
        let mut last = 0;
        let mut buffer = [0; 64 * 1024];
        loop {
            let count = input
                .read(&mut buffer)
                .map_err(|_| "Загрузка прервалась. Попробуйте снова.")?;
            if count == 0 {
                break;
            }
            total += count as u64;
            if total > self.asset.size {
                return Err("Размер установщика превышает ожидаемый".into());
            }
            output
                .write_all(&buffer[..count])
                .map_err(|e| format!("Запись установщика: {e}"))?;
            hash.update(&buffer[..count]);
            let percent = 100 * total / self.asset.size;
            if percent != last {
                progress(percent);
                last = percent;
            }
        }
        let digest = format!("sha256:{:x}", hash.finalize());
        if total != self.asset.size || self.asset.digest.as_ref() != Some(&digest) {
            return Err("Размер или SHA-256 не совпадает. Установка отменена.".into());
        }
        Ok(())
    }
}

struct Installer {
    directory: tempfile::TempDir,
    update: Update,
}

impl Installer {
    fn prepare(expected: &str, app: AppHandle) -> Result<Self, String> {
        let update = latest(CURRENT, is_msi())?
            .filter(|u| u.version == expected)
            .ok_or("Релиз изменился. Проверьте обновления ещё раз.")?;
        // The installer runs elevated. Keep it outside user-writable download directories.
        let base = std::env::var_os("ProgramFiles").ok_or("Не найден каталог Program Files")?;
        let directory = tempfile::Builder::new()
            .prefix("vlessok-update-")
            .tempdir_in(base)
            .map_err(|e| format!("Создание каталога обновления: {e}"))?;
        let mut file = std::fs::File::create_new(directory.path().join(&update.asset.name))
            .map_err(|e| format!("Создание файла обновления: {e}"))?;
        update.download(&mut file, |percent| {
            let _ = app.emit_to("main", "update-progress", percent);
        })?;
        file.sync_all()
            .map_err(|e| format!("Сохранение обновления: {e}"))?;
        Ok(Self { directory, update })
    }

    fn launch(self) -> Result<(), String> {
        let path = self.directory.path().join(&self.update.asset.name);
        let mut command = if self.update.msi {
            let root = std::env::var_os("SystemRoot").ok_or("Не найден каталог Windows")?;
            let mut cmd = Command::new(Path::new(&root).join("System32/msiexec.exe"));
            cmd.arg("/i")
                .arg(&path)
                .args(["/passive", "/norestart", "LAUNCHAPP=1"]);
            cmd
        } else {
            let mut cmd = Command::new(&path);
            cmd.args(["/P", "/UPDATE", "/R"]);
            cmd
        };
        command
            .current_dir(self.directory.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Не удалось запустить установщик: {e}"))?;
        // msiexec may still need the package after the application has exited.
        let directory = self.directory.keep();
        for entry in [&path, &directory] {
            let wide: Vec<u16> = entry.as_os_str().encode_wide().chain([0]).collect();
            if let Err(e) = unsafe {
                MoveFileExW(
                    PCWSTR(wide.as_ptr()),
                    PCWSTR::null(),
                    MOVEFILE_DELAY_UNTIL_REBOOT,
                )
            } {
                log::warn!("Не удалось запланировать удаление обновления: {e}");
            }
        }
        Ok(())
    }
}

#[tauri::command]
pub async fn install_update(window: tauri::WebviewWindow, version: String) -> Result<(), String> {
    static BUSY: AtomicBool = AtomicBool::new(false);
    if window.label() != "main" || BUSY.swap(true, Ordering::AcqRel) {
        return Err("Обновление уже выполняется".into());
    }
    let app = window.app_handle().clone();
    let result = install(&app, version).await;
    if result.is_err() {
        BUSY.store(false, Ordering::Release);
    } else {
        app.exit(0);
    }
    result
}

async fn install(app: &AppHandle, version: String) -> Result<(), String> {
    let handle = app.clone();
    let installer =
        tauri::async_runtime::spawn_blocking(move || Installer::prepare(&version, handle))
            .await
            .map_err(|e| e.to_string())??;
    let state = app.state::<AppState>();
    if state.closing.swap(true, Ordering::AcqRel) {
        return Err("Приложение уже закрывается".into());
    }
    let result = async {
        // Serialize with connect_vless, including a request already being submitted.
        let reply = {
            let _guard = state.routing_rules.lock().unwrap();
            app.state::<SessionService>().stop(false, false)?
        };
        wait_for_cleanup(reply).await?;
        installer.launch()
    }
    .await;
    if result.is_err() {
        state.closing.store(false, Ordering::Release);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release() -> Release {
        let assets = ["-setup.exe", "_en-US.msi"]
            .into_iter()
            .map(|suffix| Asset {
                name: format!("vlessok_1.2.14_x64{suffix}"),
                state: "uploaded".into(),
                size: 3,
                digest: Some(format!("sha256:{:x}", Sha256::digest(b"abc"))),
            })
            .collect();
        Release {
            tag_name: "v1.2.14".into(),
            draft: false,
            prerelease: false,
            assets,
        }
    }

    #[test]
    fn selects_only_newer_stable_matching_installers() {
        for (msi, suffix) in [(true, ".msi"), (false, ".exe")] {
            let update = release().select("1.2.9", msi).unwrap().unwrap();
            assert!(update.asset.name.ends_with(suffix));
            assert!(release().select("1.2.14", msi).unwrap().is_none());
            assert!(release().select("1.3.0", msi).unwrap().is_none());
        }
        let mut r = release();
        r.draft = true;
        assert!(r.select("1.2.13", false).unwrap().is_none());
        let mut r = release();
        r.prerelease = true;
        assert!(r.select("1.2.13", false).unwrap().is_none());
        let mut r = release();
        r.tag_name.push_str("-beta.1");
        assert!(r.select("1.2.13", false).unwrap().is_none());
    }

    #[test]
    fn rejects_missing_or_invalid_metadata() {
        for change in [
            |a: &mut Asset| a.digest = None,
            |a: &mut Asset| a.digest = Some("sha256:abcd".into()),
            |a: &mut Asset| a.size = MAX_SIZE + 1,
            |a: &mut Asset| a.size = 0,
            |a: &mut Asset| a.state = "open".into(),
            |a: &mut Asset| a.name = "another.exe".into(),
        ] {
            let mut r = release();
            change(&mut r.assets[0]);
            assert!(r.select("1.2.13", false).is_err());
        }
    }

    #[test]
    fn rejects_corrupt_short_and_oversized_downloads() {
        let update = release().select("1.2.13", false).unwrap().unwrap();
        let mut saved = Vec::new();
        update
            .verify_stream(&b"abc"[..], &mut saved, |p| assert_eq!(p, 100))
            .unwrap();
        assert_eq!(saved, b"abc");
        for bytes in ["xyz", "ab", "abcd"] {
            assert!(update
                .verify_stream(bytes.as_bytes(), std::io::sink(), |_| {})
                .is_err());
        }
    }

    #[test]
    #[ignore = "Downloads both public Windows installers without executing them"]
    fn verify_latest_github_assets() {
        for msi in [false, true] {
            let update = latest("0.0.0", msi).unwrap().unwrap();
            update.download(std::io::sink(), |_| {}).unwrap();
            println!("Verified {}", update.asset.name);
        }
    }
}
