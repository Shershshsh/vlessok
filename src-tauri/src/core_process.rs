use crate::platform::windows::ProcessJob;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use tempfile::TempPath;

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
            command.creation_flags(0x08000000);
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
            if let Err(error) = self.child.kill() {
                if self.child.try_wait().ok().flatten().is_none() {
                    return Err(format!("{}: завершение: {error}", self.name));
                }
            }
            self.child
                .wait()
                .map_err(|e| format!("{}: ожидание завершения: {e}", self.name))?;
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
