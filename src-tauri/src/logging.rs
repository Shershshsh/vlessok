use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const DEBUG_FILES_TO_KEEP: usize = 6;

struct RollingLog {
    file: Option<File>,
    path: PathBuf,
    written: u64,
}

impl RollingLog {
    fn open(path: PathBuf) -> io::Result<Self> {
        rotate(&path)?;
        let file = File::create(&path)?;
        Ok(Self {
            file: Some(file),
            path,
            written: 0,
        })
    }
}

fn rotate(path: &Path) -> io::Result<()> {
    if path.is_file() {
        let previous = path.with_extension("1.log");
        match fs::remove_file(&previous) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        fs::rename(path, previous)?;
    }
    Ok(())
}

impl Write for RollingLog {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.written + data.len() as u64 > MAX_FILE_BYTES {
            drop(self.file.take());
            rotate(&self.path)?;
        }
        if self.file.is_none() {
            self.file = Some(File::create(&self.path)?);
            self.written = 0;
        }
        let limit = (MAX_FILE_BYTES - self.written) as usize;
        let data = &data[..data.len().min(limit)];
        self.file.as_mut().unwrap().write_all(data)?;
        self.written += data.len() as u64;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(file) = &mut self.file {
            file.flush()?;
        }
        Ok(())
    }
}

pub fn init(dir: &Path) {
    let debug = dir.join("debug.enabled").is_file();
    let mut logger =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(if debug {
            "debug"
        } else {
            "info"
        }));
    let name = if debug {
        format!(
            "vlessok_debug_{}.log",
            chrono::Local::now().format("%Y%m%d_%H%M%S_%3f")
        )
    } else {
        "vlessok_latest.log".into()
    };
    match fs::create_dir_all(dir).and_then(|_| RollingLog::open(dir.join(name))) {
        Ok(log) => {
            logger.target(env_logger::Target::Pipe(Box::new(log)));
        }
        Err(error) => eprintln!("Не удалось открыть журнал приложения: {error}"),
    }
    logger.init();
    if let Err(error) = prune_debug_logs(dir) {
        log::warn!("Очистка старых журналов: {error}");
    }
}

fn prune_debug_logs(dir: &Path) -> io::Result<()> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if entry.file_type()?.is_file()
            && (name.starts_with("vlessok_debug_") || name.starts_with("vlessok_2"))
            && name.ends_with(".log")
        {
            files.push(entry.path());
        }
    }
    files.sort_unstable_by(|a, b| b.cmp(a));
    for path in files.into_iter().skip(DEBUG_FILES_TO_KEEP) {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prunes_old_debug_and_legacy_timestamped_logs() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("vlessok_latest.log"), b"latest").unwrap();
        for name in [
            "vlessok_20261117_081236.log",
            "vlessok_20261130_113754.log",
            "vlessok_debug_20261204_144441_721.log",
            "vlessok_debug_20261204_160023_046.log",
            "vlessok_debug_20261204_212335_870.log",
            "vlessok_debug_20261206_142615_560.1.log",
            "vlessok_debug_20261206_142615_560.log",
            "vlessok_debug_20261209_114206_951.log",
        ] {
            fs::write(dir.path().join(name), b"log").unwrap();
        }
        prune_debug_logs(dir.path()).unwrap();
        assert!(dir.path().join("vlessok_latest.log").is_file());
        assert!(!dir.path().join("vlessok_20261117_081236.log").exists());
        assert!(!dir.path().join("vlessok_20261130_113754.log").exists());
        assert!(dir.path().join("vlessok_debug_20261209_114206_951.log").is_file());
    }
}
