use crate::platform::windows::ProcessJob;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use tempfile::TempPath;

pub struct CoreSession {
    pub id: u64,
    pub tun_name: &'static str,
    pub tun_mtu: u32,
    pub dns_port: u16,
    pub signals: Signals,
}

pub struct CoreProcess {
    name: &'static str,
    child: Child,
    config: Option<TempPath>,
    job: Option<ProcessJob>,
    readers: Vec<JoinHandle<()>>,
}

impl CoreProcess {
    pub fn spawn(
        name: &'static str,
        binary: &Path,
        args: &[&str],
        config: &str,
        session_id: u64,
        observe: impl Fn(&str) + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let job = ProcessJob::new()?;
        let mut file = tempfile::Builder::new()
            .prefix("vlessok-")
            .suffix(".json")
            .tempfile()
            .map_err(|e| format!("{name}: временный конфиг: {e}"))?;
        file.write_all(config.as_bytes())
            .map_err(|e| format!("{name}: запись конфига: {e}"))?;
        let path = file.into_temp_path();
        let mut command = Command::new(binary);
        command
            .args(args)
            .arg(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
            command.creation_flags(0x08000000 | 0x00000200);
        }
        let mut child = command
            .spawn()
            .map_err(|e| format!("{name}: создание процесса: {e}"))?;
        if let Err(error) = job.assign_process(&child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{name}: {error}"));
        }

        log::info!("[session={session_id} {name}] PID {}", child.id());
        let observe = Arc::new(observe);
        let readers = vec![
            read_stream(
                child.stdout.take().unwrap(),
                session_id,
                name,
                observe.clone(),
            ),
            read_stream(child.stderr.take().unwrap(), session_id, name, observe),
        ];
        Ok(Self {
            name,
            child,
            config: Some(path),
            job: Some(job),
            readers,
        })
    }

    pub fn check_running(&mut self) -> Result<(), String> {
        match self.child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => {
                self.drain_output();
                Err(format!("{} завершился с кодом {status}", self.name))
            }
            Err(error) => Err(format!("{}: проверка процесса: {error}", self.name)),
        }
    }

    #[cfg(test)]
    pub fn config_path(&self) -> PathBuf {
        self.config.as_ref().unwrap().to_path_buf()
    }

    pub fn stop(&mut self) -> Result<(), String> {
        if self
            .child
            .try_wait()
            .map_err(|e| format!("{}: статус: {e}", self.name))?
            .is_none()
        {
            #[cfg(windows)]
            let exited_gracefully = {
                request_graceful_stop(self.child.id());
                let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2500);
                let mut stopped = false;
                while std::time::Instant::now() < deadline {
                    if self.child.try_wait().ok().flatten().is_some() {
                        stopped = true;
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                stopped
            };
            #[cfg(not(windows))]
            let exited_gracefully = false;

            if !exited_gracefully {
                if let Err(error) = self.child.kill() {
                    if self.child.try_wait().ok().flatten().is_none() {
                        return Err(format!("{}: завершение: {error}", self.name));
                    }
                }
                self.child
                    .wait()
                    .map_err(|e| format!("{}: ожидание завершения: {e}", self.name))?;
            }
        }
        self.drain_output();
        if let Some(config) = &self.config {
            match std::fs::remove_file(config) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(format!(
                        "{}: удаление временного конфига: {error}",
                        self.name
                    ));
                }
                _ => self.config = None,
            }
        }
        Ok(())
    }

    fn drain_output(&mut self) {
        self.job.take();
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }
}

impl Drop for CoreProcess {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            log::error!("{error}");
        }
    }
}

fn read_stream(
    stream: impl Read + Send + 'static,
    session_id: u64,
    core: &'static str,
    observe: Arc<impl Fn(&str) + Send + Sync + 'static>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
            match line {
                Ok(line) => {
                    observe(&line);
                    log::debug!("[session={session_id} {core}] {line}");
                }
                Err(error) => {
                    log::warn!("[session={session_id} {core}] чтение потока: {error}");
                    break;
                }
            }
        }
    })
}

pub fn resolve_binary(name: &str) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("Путь к приложению: {e}"))?;
    let dir = exe.parent().ok_or("Каталог приложения не найден")?;
    [
        dir.join("binaries"),
        dir.join("../../binaries"),
        dir.join("../../../src-tauri/binaries"),
    ]
    .into_iter()
    .map(|dir| dir.join(name))
    .find(|path| path.is_file())
    .ok_or_else(|| format!("{name} отсутствует в каталоге binaries"))
}

#[derive(Clone, Default)]
pub struct CoreSignals {
    pub ready: bool,
    pub fatal: Option<String>,
    pub route: Option<bool>,
    pub route_generation: u64,
}

pub type Signals = Arc<Mutex<CoreSignals>>;

#[cfg(windows)]
fn request_graceful_stop(pid: u32) {
    use std::os::windows::process::CommandExt;

    let Some(system_root) = std::env::var_os("SystemRoot") else {
        return;
    };
    let ps = PathBuf::from(system_root).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let script = r#"
        $pidVal = [uint32]$env:VLESSOK_STOP_PID
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class CtrlBreak {
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool FreeConsole();
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool AttachConsole(uint dwProcessId);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetConsoleCtrlHandler(IntPtr HandlerRoutine, bool Add);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GenerateConsoleCtrlEvent(uint dwCtrlEvent, uint dwProcessGroupId);
}
"@
        [CtrlBreak]::FreeConsole() | Out-Null
        if ([CtrlBreak]::AttachConsole($pidVal)) {
            [CtrlBreak]::SetConsoleCtrlHandler([IntPtr]::Zero, $true) | Out-Null
            [CtrlBreak]::GenerateConsoleCtrlEvent(1, $pidVal) | Out-Null
            [CtrlBreak]::FreeConsole() | Out-Null
        }
    "#;
    let Ok(mut child) = Command::new(ps)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("VLESSOK_STOP_PID", pid.to_string())
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        if child.try_wait().ok().flatten().is_some() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let _ = child.kill();
    let _ = child.wait();
}
