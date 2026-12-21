use crate::core_process::resolve_binary;
use crate::routing::{RoutingMode, RoutingRules};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const ADS: &str = "geosite:category-ads-all";
const DOWNLOAD_LIMIT: u64 = 32 * 1024 * 1024;
static UPDATES: std::sync::OnceLock<std::sync::mpsc::Sender<(PathBuf, RoutingRules)>> =
    std::sync::OnceLock::new();

pub struct GeoList {
    pub tag: String,
    url: String,
}

impl GeoList {
    pub fn from_rule(rule: &str) -> Result<Option<Self>, String> {
        let rule = match rule {
            "russia_pack" => return Ok(None),
            "telegram_combo" => "geosite:telegram",
            "discord_combo" => "geosite:discord",
            other => other,
        };
        let (kind, name) = rule
            .split_once(':')
            .ok_or("Укажите geosite:<имя>, geoip:<имя> или пресет")?;
        if !matches!(kind, "geosite" | "geoip")
            || name.is_empty()
            || name.len() > 80
            || !name.as_bytes()[0].is_ascii_alphanumeric()
            || !name.bytes().all(|c| {
                c.is_ascii_lowercase()
                    || c.is_ascii_digit()
                    || matches!(c, b'-' | b'_' | b'@' | b'.')
            })
        {
            return Err(format!("Недопустимое имя списка: {rule}"));
        }
        let tag = format!("{kind}-{name}");
        let url =
            format!("https://raw.githubusercontent.com/SagerNet/sing-{kind}/rule-set/{tag}.srs");
        Ok(Some(Self { tag, url }))
    }

    fn path(&self, dir: &Path) -> PathBuf {
        dir.join("geo-v1.13").join(format!("{}.srs", self.tag))
    }
}

#[derive(Default)]
pub struct RuleSets(BTreeMap<String, Value>);

impl RuleSets {
    fn add(&mut self, tag: &str, path: &Path, format: &str) -> Result<(), String> {
        let value = json!({"tag": tag, "type": "local", "format": format, "path": path});
        match self.0.get(tag) {
            Some(existing) if existing != &value => {
                Err(format!("Конфликт источников для списка {tag}"))
            }
            Some(_) => Ok(()),
            None => {
                self.0.insert(tag.into(), value);
                Ok(())
            }
        }
    }

    pub fn values(self) -> Vec<Value> {
        self.0.into_values().collect()
    }
}

fn is_required(rule: &str) -> bool {
    !matches!(rule, "telegram_combo" | "discord_combo")
}

pub fn apply(
    route: &mut Vec<Value>,
    rules: Option<&RoutingRules>,
    dir: &Path,
) -> Result<(RuleSets, &'static str), String> {
    let mut registry = RuleSets::default();
    let rule_mode = rules.filter(|r| r.routing_mode == RoutingMode::Rule);
    // Явные пользовательские домены всегда приоритетнее встроенных direct-исключений.
    if let Some(rules) = rule_mode {
        if !rules.domains.is_empty() {
            route.push(json!({"domain_suffix": rules.domains, "outbound": "proxy"}));
        }
    }
    route.push(json!({"domain_keyword": ["yandex", "metrika", "yastatic"], "outbound": "direct"}));
    let ads = GeoList::from_rule(ADS)?.unwrap();
    let ads_path = ads.path(dir);
    if ads_path.is_file() {
        registry.add(&ads.tag, &ads_path, "binary")?;
        route.push(json!({"rule_set": [&ads.tag], "action": "reject"}));
    }
    let Some(rules) = rule_mode else {
        let outside = dir.join("outside.json");
        if outside.is_file() {
            registry.add("outside-pack", &outside, "source")?;
            route.push(json!({"rule_set": ["outside-pack"], "outbound": "direct"}));
        }
        return Ok((registry, "proxy"));
    };
    let mut proxy_tags = Vec::new();
    let mut has_inside = false;
    for rule in &rules.geo_rules {
        let tag = match GeoList::from_rule(rule)? {
            Some(list) if list.path(dir).is_file() => {
                registry.add(&list.tag, &list.path(dir), "binary")?;
                list.tag
            }
            Some(list) if is_required(rule) => {
                return Err(format!("Обязательный список недоступен: {}", list.tag));
            }
            None if dir.join("inside.json").is_file() => {
                registry.add("inside-pack", &dir.join("inside.json"), "source")?;
                has_inside = true;
                continue;
            }
            _ => continue,
        };
        if !proxy_tags.contains(&tag) {
            proxy_tags.push(tag);
        }
    }
    // Активный inside.json ставим выше outside.json, чтобы разрешить пересечения (например, showip.net).
    if has_inside {
        route.push(json!({"rule_set": ["inside-pack"], "outbound": "proxy"}));
    }
    let outside = dir.join("outside.json");
    if outside.is_file() {
        registry.add("outside-pack", &outside, "source")?;
        route.push(json!({"rule_set": ["outside-pack"], "outbound": "direct"}));
    }
    if !proxy_tags.is_empty() {
        route.push(json!({"rule_set": proxy_tags, "outbound": "proxy"}));
    }
    Ok((registry, "direct"))
}

pub fn missing(dir: &Path, rules: &RoutingRules) -> Result<(Vec<String>, Vec<String>), String> {
    let mut required = BTreeSet::new();
    let mut optional = BTreeSet::new();
    for (list, is_required) in geo_lists(rules)? {
        if !list.path(dir).is_file() {
            if is_required {
                required.insert(list.tag);
            } else {
                optional.insert(list.tag);
            }
        }
    }
    optional.retain(|tag| !required.contains(tag));
    Ok((
        required.into_iter().collect(),
        optional.into_iter().collect(),
    ))
}

fn geo_lists(rules: &RoutingRules) -> Result<Vec<(GeoList, bool)>, String> {
    let mut lists = vec![(GeoList::from_rule(ADS)?.unwrap(), false)];
    if rules.routing_mode == RoutingMode::Rule {
        for rule in &rules.geo_rules {
            if let Some(list) = GeoList::from_rule(rule)? {
                lists.push((list, is_required(rule)));
            }
        }
    }
    Ok(lists)
}

pub fn update(dir: &Path, rules: &RoutingRules) {
    let updates = UPDATES.get_or_init(|| {
        let (send, receive) = std::sync::mpsc::channel::<(PathBuf, RoutingRules)>();
        std::thread::spawn(move || {
            while let Ok(update) = receive.recv() {
                let (dir, rules) = receive.try_iter().last().unwrap_or(update);
                let mut lists = match geo_lists(&rules) {
                    Ok(lists) => lists,
                    Err(error) => {
                        log::warn!("Списки правил: {error}");
                        continue;
                    }
                };
                lists.sort_by_key(|(_, required)| !required);
                let mut visited = BTreeSet::new();
                for (list, _) in lists {
                    if visited.insert(list.tag.clone()) {
                        if let Err(error) = download(&dir, &list) {
                            log::warn!("Список {}: {error}", list.tag);
                        }
                    }
                }
            }
        });
        send
    });
    let _ = updates.send((dir.to_owned(), rules.clone()));
}

fn download(dir: &Path, list: &GeoList) -> Result<(), String> {
    let path = list.path(dir);
    if path
        .metadata()
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|time| time.elapsed().ok())
        .is_some_and(|age| age < Duration::from_secs(24 * 60 * 60))
    {
        return Ok(());
    }
    let parent = path.parent().unwrap();
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let mut candidate = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    let response = ureq::get(&list.url)
        .timeout(Duration::from_secs(10))
        .call()
        .map_err(|e| e.to_string())?;
    let size = std::io::copy(
        &mut response.into_reader().take(DOWNLOAD_LIMIT + 1),
        &mut candidate,
    )
    .map_err(|e| e.to_string())?;
    if size > DOWNLOAD_LIMIT {
        return Err("Превышен размер файла списка".into());
    }
    candidate.flush().map_err(|e| e.to_string())?;
    let output_path = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| e.to_string())?
        .into_temp_path();
    let mut command = std::process::Command::new(resolve_binary("sing-box.exe")?);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let result = command
        .args(["rule-set", "decompile"])
        .arg(candidate.path())
        .arg("--output")
        .arg(&output_path)
        .output()
        .map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err(format!(
            "Проверка формата SRS: {}",
            String::from_utf8_lossy(&result.stderr).trim()
        ));
    }
    candidate.as_file().sync_all().map_err(|e| e.to_string())?;
    candidate.persist(path).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_manual_list_cannot_be_omitted_from_a_generated_config() {
        let dir = tempfile::tempdir().unwrap();
        let mut rules = RoutingRules {
            geo_rules: vec!["telegram_combo".into()],
            ..RoutingRules::default()
        };
        let build = |rules: &RoutingRules| apply(&mut Vec::new(), Some(rules), dir.path());
        assert!(build(&rules).is_ok());
        rules.geo_rules.push("geosite:telegram".into());
        assert!(matches!(build(&rules), Err(error) if error.contains("geosite-telegram")));
        rules.routing_mode = RoutingMode::Global;
        assert!(build(&rules).is_ok());
    }
}
