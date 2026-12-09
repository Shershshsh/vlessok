use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

const LISTS: [(&str, &str, &str); 2] = [
    (
        "inside.json",
        "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-raw.lst",
        include_str!("inside_base.lst"),
    ),
    (
        "outside.json",
        "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/outside-raw.lst",
        include_str!("outside_base.lst"),
    ),
];

pub fn ensure_base(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("Каталог Russia Pack: {e}"))?;
    for (name, _, base) in LISTS {
        let path = dir.join(name);
        if !valid_file(&path) {
            save(&path, base, "").map_err(|e| format!("Russia Pack {name}: {e}"))?;
        }
    }
    Ok(())
}

pub fn ensure_russia_pack_files(dir: &Path) {
    let dir = dir.to_path_buf();
    std::thread::spawn(move || {
        for (name, url, base) in LISTS {
            if let Err(error) = update_list(&dir.join(name), url, base) {
                log::warn!("Russia Pack {name}: {error}");
            }
        }
    });
}

fn update_list(path: &Path, url: &str, base: &str) -> Result<(), String> {
    let remote = ureq::get(url)
        .timeout(Duration::from_secs(10))
        .call()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())?;
    let domains = domains(&remote)
        .filter(|name| !name.ends_with(".ua"))
        .collect::<Vec<_>>();
    if domains.is_empty() || domains.iter().any(|name| !valid_domain(name)) {
        return Err("Удалённый список пуст или содержит некорректный домен".into());
    }
    save(path, base, &remote)
}

fn domains(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        })
}

fn valid_file(path: &Path) -> bool {
    let read = || -> Option<bool> {
        let data = std::fs::read(path).ok()?;
        let data: Value = serde_json::from_slice(&data).ok()?;
        let rules = data["rules"].as_array()?;
        let domains = rules.first()?["domain_suffix"].as_array()?;
        Some(
            data["version"] == 1
                && rules.len() == 1
                && !domains.is_empty()
                && domains
                    .iter()
                    .all(|name| name.as_str().is_some_and(valid_domain)),
        )
    };
    read().unwrap_or(false)
}

fn save(path: &Path, base: &str, remote: &str) -> Result<(), String> {
    let names: BTreeSet<_> = domains(base)
        .chain(domains(remote))
        .filter(|domain| valid_domain(domain) && !domain.ends_with(".ua"))
        .collect();
    if names.is_empty() {
        return Err("Локальный список пуст".into());
    }
    let rule_set = json!({"version": 1, "rules": [{"domain_suffix": names}]});
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().unwrap()).map_err(|e| e.to_string())?;
    serde_json::to_writer(&mut file, &rule_set).map_err(|e| e.to_string())?;
    file.flush().map_err(|e| e.to_string())?;
    file.as_file().sync_all().map_err(|e| e.to_string())?;
    file.persist(path).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn load_domains(path: &Path) -> Vec<String> {
    let Ok(data) = std::fs::read(path) else {
        return Vec::new();
    };
    let Ok(json) = serde_json::from_slice::<Value>(&data) else {
        return Vec::new();
    };
    json["rules"]
        .as_array()
        .and_then(|rules| rules.first())
        .and_then(|rule| rule["domain_suffix"].as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str())
                .map(str::trim)
                .filter(|name| !name.is_empty() && valid_domain(name))
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
