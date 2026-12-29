use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{
    Config, PROTO_ACSETTING, PROTO_CUSTOM, PROTO_DRCOM, PROTO_EPORTAL, PROTO_EPORTAL_LEGACY,
    PROTO_RUIJIE, PROTO_SRUN,
};
use crate::portal::custom::CustomPortalRule;
use crate::util::{atomic_write, decode_text_bytes};

const PRESETS_JSON: &str = include_str!("../../../assets/presets/schools.json");
const MAX_EXTERNAL_FILES: usize = 64;
pub const MAX_EXTERNAL_FILE_BYTES: u64 = 512 * 1024;
const MAX_PRESETS_PER_FILE: usize = 256;
const MAX_CARRIERS: usize = 32;

pub const ORIGIN_BUILTIN: &str = "builtin";
pub const ORIGIN_EXTERNAL: &str = "external";
pub const ORIGIN_OVERRIDE: &str = "override";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Preset {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub campus: String,
    #[serde(default)]
    pub vendor: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub portal_scheme: String,
    #[serde(default)]
    pub portal_host: String,
    #[serde(default)]
    pub portal_port: u16,
    #[serde(default, skip_serializing_if = "is_false")]
    pub insecure_tls: bool,
    #[serde(default)]
    pub login_method: i32,
    #[serde(default)]
    pub account_prefix: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub http_method: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub send_ipm: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ac_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ruijie_service: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub js_version: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub carriers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_rule: Option<CustomPortalRule>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// Runtime provenance: `"builtin"`, `"external"`, or `"override"`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    /// Basename of the external JSON file (never a full OS path).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_file: String,
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl Preset {
    pub fn display_name(&self) -> String {
        if self.campus.is_empty() {
            self.name.clone()
        } else {
            format!("{}（{}）", self.name, self.campus)
        }
    }

    pub fn is_external(&self) -> bool {
        self.origin == ORIGIN_EXTERNAL || self.origin == ORIGIN_OVERRIDE
    }

    /// Returns a clean copy stripped of runtime provenance fields, ready to save or share.
    pub fn cleaned_for_export(&self) -> Self {
        let mut c = self.clone();
        c.id = c.id.trim().to_string();
        c.name = c.name.trim().to_string();
        c.campus = c.campus.trim().to_string();
        c.vendor = c.vendor.trim().to_string();
        c.tier = c.tier.trim().to_string();
        c.protocol = c.protocol.trim().to_ascii_lowercase();
        c.portal_scheme = c.portal_scheme.trim().to_ascii_lowercase();
        c.portal_host = c.portal_host.trim().to_string();
        c.http_method = c.http_method.trim().to_ascii_lowercase();
        c.ac_id = c.ac_id.trim().to_string();
        c.ruijie_service = c.ruijie_service.trim().to_string();
        c.js_version = c.js_version.trim().to_string();
        c.origin.clear();
        c.source_file.clear();
        c
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PresetLoadReport {
    pub builtin_count: usize,
    pub external_count: usize,
    pub override_count: usize,
    pub total_count: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub external_dir: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetImportResult {
    pub imported_ids: Vec<String>,
    pub overridden_builtin_ids: Vec<String>,
    pub saved_file: String,
    pub report: PresetLoadReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetValidationResult {
    pub ok: bool,
    pub presets: Vec<Preset>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Self-contained preset registry supporting builtin fallback + hot-merged external presets.
#[derive(Debug, Clone)]
pub struct PresetRegistry {
    external_dir: Option<PathBuf>,
    merged: Vec<Preset>,
    report: PresetLoadReport,
}

impl Default for PresetRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PresetRegistry {
    pub fn new() -> Self {
        let builtins = builtin_all();
        let builtin_count = builtins.len();
        Self {
            external_dir: None,
            merged: builtins,
            report: PresetLoadReport {
                builtin_count,
                external_count: 0,
                override_count: 0,
                total_count: builtin_count,
                external_dir: String::new(),
                warnings: Vec::new(),
            },
        }
    }

    pub fn with_external_dir(dir: &Path) -> Self {
        let mut reg = Self::new();
        reg.set_external_dir(Some(dir.to_path_buf()));
        reg
    }

    pub fn external_dir(&self) -> Option<&Path> {
        self.external_dir.as_deref()
    }

    pub fn set_external_dir(&mut self, dir: Option<PathBuf>) -> PresetLoadReport {
        self.external_dir = dir;
        self.reload()
    }

    pub fn reload(&mut self) -> PresetLoadReport {
        let builtins = builtin_all();
        let builtin_count = builtins.len();
        let mut merged = builtins;
        let mut warnings = Vec::new();
        let mut external_count = 0usize;
        let mut override_count = 0usize;

        if let Some(ref dir) = self.external_dir {
            let (ext_list, ext_warnings) = load_external_from_dir(dir);
            warnings.extend(ext_warnings);
            let mut seen_ext: HashSet<String> = HashSet::new();
            for mut p in ext_list {
                let key = p.id.to_ascii_lowercase();
                if !seen_ext.insert(key.clone()) {
                    warnings.push(format!(
                        "外部预设文件 {} 中存在重复 ID `{}`，已保留先加载项",
                        p.source_file, p.id
                    ));
                    continue;
                }
                if let Some(slot) = merged.iter_mut().find(|b| b.id.eq_ignore_ascii_case(&p.id)) {
                    p.origin = ORIGIN_OVERRIDE.to_string();
                    *slot = p;
                    override_count += 1;
                    external_count += 1;
                } else {
                    p.origin = ORIGIN_EXTERNAL.to_string();
                    merged.push(p);
                    external_count += 1;
                }
            }
        }

        let report = PresetLoadReport {
            builtin_count,
            external_count,
            override_count,
            total_count: merged.len(),
            external_dir: self
                .external_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            warnings,
        };
        self.merged = merged;
        self.report = report.clone();
        report
    }

    pub fn report(&self) -> PresetLoadReport {
        self.report.clone()
    }

    pub fn all(&self) -> Vec<Preset> {
        self.merged.clone()
    }

    pub fn find(&self, id: &str) -> Option<Preset> {
        let target = id.trim();
        if target.is_empty() {
            return None;
        }
        self.merged
            .iter()
            .find(|p| p.id.eq_ignore_ascii_case(target))
            .cloned()
    }

    pub fn match_host(&self, host: &str) -> Option<Preset> {
        let target = host.trim();
        if target.is_empty() {
            return None;
        }
        // Prefer external/override presets if multiple share a host.
        self.merged
            .iter()
            .find(|p| p.is_external() && !p.portal_host.is_empty() && p.portal_host.eq_ignore_ascii_case(target))
            .or_else(|| {
                self.merged
                    .iter()
                    .find(|p| !p.portal_host.is_empty() && p.portal_host.eq_ignore_ascii_case(target))
            })
            .cloned()
    }

    pub fn search(&self, query: &str) -> Vec<Preset> {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return self.all();
        }
        self.merged
            .iter()
            .filter(|p| {
                let hay = format!(
                    "{} {} {} {} {} {} {}",
                    p.id, p.name, p.campus, p.vendor, p.protocol, p.portal_host, p.origin
                )
                .to_lowercase();
                hay.contains(&q)
            })
            .cloned()
            .collect()
    }

    pub fn custom_detect_presets(&self) -> Vec<Preset> {
        self.merged
            .iter()
            .filter(|p| {
                p.protocol.eq_ignore_ascii_case(PROTO_CUSTOM)
                    && p.custom_rule.as_ref().is_some_and(|r| r.detect.is_some())
            })
            .cloned()
            .collect()
    }
}

fn builtin_static() -> &'static [Preset] {
    static CACHE: OnceLock<Vec<Preset>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut list: Vec<Preset> =
            serde_json::from_str(PRESETS_JSON).expect("embedded schools.json valid");
        for p in &mut list {
            p.origin = ORIGIN_BUILTIN.to_string();
        }
        list
    })
}

pub fn builtin_all() -> Vec<Preset> {
    builtin_static().to_vec()
}

fn global_registry() -> &'static RwLock<PresetRegistry> {
    static REG: OnceLock<RwLock<PresetRegistry>> = OnceLock::new();
    REG.get_or_init(|| RwLock::new(PresetRegistry::new()))
}

pub fn configure_external_dir(dir: &Path) -> PresetLoadReport {
    let mut guard = global_registry().write().unwrap_or_else(|e| e.into_inner());
    guard.set_external_dir(Some(dir.to_path_buf()))
}

pub fn reload() -> PresetLoadReport {
    let mut guard = global_registry().write().unwrap_or_else(|e| e.into_inner());
    guard.reload()
}

pub fn load_report() -> PresetLoadReport {
    let guard = global_registry().read().unwrap_or_else(|e| e.into_inner());
    guard.report()
}

pub fn all() -> Vec<Preset> {
    let guard = global_registry().read().unwrap_or_else(|e| e.into_inner());
    guard.all()
}

pub fn find(id: &str) -> Option<Preset> {
    let guard = global_registry().read().unwrap_or_else(|e| e.into_inner());
    guard.find(id)
}

pub fn match_host(host: &str) -> Option<Preset> {
    let guard = global_registry().read().unwrap_or_else(|e| e.into_inner());
    guard.match_host(host)
}

pub fn search(query: &str) -> Vec<Preset> {
    let guard = global_registry().read().unwrap_or_else(|e| e.into_inner());
    guard.search(query)
}

pub fn custom_detect_presets() -> Vec<Preset> {
    let guard = global_registry().read().unwrap_or_else(|e| e.into_inner());
    guard.custom_detect_presets()
}

pub fn parse_presets_json(text: &str) -> Result<Vec<Preset>, String> {
    if text.len() > MAX_EXTERNAL_FILE_BYTES as usize {
        return Err(format!(
            "预设 JSON 体积超过上限（最大 {} KB）",
            MAX_EXTERNAL_FILE_BYTES / 1024
        ));
    }
    let trimmed = text.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("预设 JSON 内容为空".to_string());
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("JSON 语法无效：{e}"))?;
    let raw_list: Vec<Preset> = match val {
        Value::Array(_) => {
            serde_json::from_value(val).map_err(|e| format!("预设数组格式无效：{e}"))?
        }
        Value::Object(ref map) => {
            if let Some(arr) = map.get("presets") {
                serde_json::from_value(arr.clone())
                    .map_err(|e| format!("presets 字段数组格式无效：{e}"))?
            } else {
                let single: Preset =
                    serde_json::from_value(val).map_err(|e| format!("单条预设格式无效：{e}"))?;
                vec![single]
            }
        }
        _ => return Err("预设 JSON 根节点必须为对象或数组".to_string()),
    };
    if raw_list.is_empty() {
        return Err("预设列表为空，至少需要 1 条预设".to_string());
    }
    if raw_list.len() > MAX_PRESETS_PER_FILE {
        return Err(format!("单次预设数量超过上限（{MAX_PRESETS_PER_FILE}）"));
    }
    let mut cleaned = Vec::with_capacity(raw_list.len());
    let mut seen = HashSet::new();
    for (idx, p) in raw_list.into_iter().enumerate() {
        let item = p.cleaned_for_export();
        validate_preset(&item).map_err(|e| format!("第 {} 条预设（{}）校验失败：{e}", idx + 1, item.id))?;
        let key = item.id.to_ascii_lowercase();
        if !seen.insert(key) {
            return Err(format!("存在重复预设 ID：{}", item.id));
        }
        cleaned.push(item);
    }
    Ok(cleaned)
}

pub fn validate_presets_json(text: &str) -> Result<PresetValidationResult, String> {
    let presets = parse_presets_json(text)?;
    let builtins = builtin_static();
    let mut warnings = Vec::new();
    for p in &presets {
        if builtins.iter().any(|b| b.id.eq_ignore_ascii_case(&p.id)) {
            warnings.push(format!("预设 `{}` 与内置预设同名，导入后将覆盖内置版本", p.id));
        }
    }
    Ok(PresetValidationResult {
        ok: true,
        presets,
        warnings,
    })
}

pub fn validate_preset(p: &Preset) -> Result<(), String> {
    let id = p.id.trim();
    if id.is_empty() || id.len() > 64 {
        return Err("id 不能为空且长度需在 1–64 字符之间".to_string());
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("id 仅允许英文字母、数字、短横线 (-) 与下划线 (_)".to_string());
    }
    let name = p.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err("name 不能为空且不超过 80 字".to_string());
    }
    let proto = p.protocol.trim().to_ascii_lowercase();
    let allowed_protos = [
        PROTO_EPORTAL,
        PROTO_EPORTAL_LEGACY,
        PROTO_ACSETTING,
        PROTO_DRCOM,
        PROTO_SRUN,
        PROTO_RUIJIE,
        PROTO_CUSTOM,
    ];
    if !allowed_protos.contains(&proto.as_str()) {
        return Err(format!(
            "protocol 不受支持：`{}`（可选：{}）",
            p.protocol,
            allowed_protos.join(", ")
        ));
    }
    let scheme = p.portal_scheme.trim().to_ascii_lowercase();
    if !scheme.is_empty() && scheme != "http" && scheme != "https" {
        return Err(format!("portal_scheme 仅支持 http 或 https，收到：`{}`", p.portal_scheme));
    }
    let host = p.portal_host.trim();
    if !host.is_empty()
        && (host.contains("://")
            || host.contains('/')
            || host.contains('?')
            || host.contains('#')
            || host.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return Err(format!(
            "portal_host 应为纯主机名或 IP（不含协议和路径），收到：`{host}`"
        ));
    }
    let hm = p.http_method.trim().to_ascii_lowercase();
    if !hm.is_empty() {
        let ok = if proto == PROTO_CUSTOM {
            matches!(hm.as_str(), "get" | "post" | "post_json")
        } else {
            matches!(hm.as_str(), "get" | "post")
        };
        if !ok {
            return Err(format!("http_method 无效：`{}`", p.http_method));
        }
    }
    if p.carriers.len() > MAX_CARRIERS {
        return Err(format!("carriers 数量超过上限（{MAX_CARRIERS}）"));
    }
    if proto == PROTO_CUSTOM {
        let Some(ref rule) = p.custom_rule else {
            return Err("protocol=custom 时必须提供 custom_rule".to_string());
        };
        rule.validate()?;
    } else if let Some(ref rule) = p.custom_rule {
        rule.validate()?;
    }
    Ok(())
}

pub fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn ensure_safe_presets_dir(dir: &Path) -> Result<(), String> {
    if dir.exists() {
        if is_reparse_or_symlink(dir) {
            return Err("安全限制：拒绝访问符号链接或目录联接（Junction）形式的外部预设目录".to_string());
        }
        if !dir.is_dir() {
            return Err("外部预设路径不是有效目录".to_string());
        }
    }
    Ok(())
}

pub fn load_external_from_dir(dir: &Path) -> (Vec<Preset>, Vec<String>) {
    let mut loaded = Vec::new();
    let mut warnings = Vec::new();
    if let Err(e) = ensure_safe_presets_dir(dir) {
        warnings.push(e);
        return (loaded, warnings);
    }
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (loaded, warnings),
        Err(e) => {
            warnings.push(format!("读取外部预设目录失败：{e}"));
            return (loaded, warnings);
        }
    };

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for ent in entries.flatten() {
        let path = ent.path();
        if is_reparse_or_symlink(&path) {
            if let Some(n) = path.file_name().and_then(|s| s.to_str()) {
                warnings.push(format!("跳过外部预设 {n}：禁止加载符号链接或重解析点"));
            }
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.to_ascii_lowercase().ends_with(".json") {
            continue;
        }
        files.push((name.to_string(), path));
    }
    files.sort_by_key(|a| a.0.to_ascii_lowercase());
    if files.len() > MAX_EXTERNAL_FILES {
        warnings.push(format!(
            "外部预设文件数（{}）超过上限 {MAX_EXTERNAL_FILES}，仅加载前 {MAX_EXTERNAL_FILES} 个",
            files.len()
        ));
        files.truncate(MAX_EXTERNAL_FILES);
    }

    for (fname, path) in files {
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                warnings.push(format!("跳过外部预设 {fname}：无法读取元信息（{e}）"));
                continue;
            }
        };
        if meta.len() > MAX_EXTERNAL_FILE_BYTES {
            warnings.push(format!(
                "跳过外部预设 {fname}：文件体积超过 {} KB 限制",
                MAX_EXTERNAL_FILE_BYTES / 1024
            ));
            continue;
        }
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                warnings.push(format!("跳过外部预设 {fname}：读取失败（{e}）"));
                continue;
            }
        };
        let text = decode_text_bytes(&raw);
        match parse_presets_json(&text) {
            Ok(mut items) => {
                for p in &mut items {
                    p.source_file = fname.clone();
                }
                loaded.extend(items);
            }
            Err(e) => {
                warnings.push(format!("跳过外部预设 {fname}：{e}"));
            }
        }
    }

    (loaded, warnings)
}

pub fn import_presets_json(
    dir: &Path,
    json_text: &str,
    filename_hint: Option<&str>,
) -> Result<PresetImportResult, String> {
    let presets = parse_presets_json(json_text)?;
    ensure_safe_presets_dir(dir)?;
    fs::create_dir_all(dir).map_err(|e| format!("创建外部预设目录失败：{e}"))?;
    ensure_safe_presets_dir(dir)?;

    let imported_ids: Vec<String> = presets.iter().map(|p| p.id.clone()).collect();
    let builtins = builtin_static();
    let overridden_builtin_ids: Vec<String> = imported_ids
        .iter()
        .filter(|id| builtins.iter().any(|b| b.id.eq_ignore_ascii_case(id)))
        .cloned()
        .collect();

    let saved_file = choose_non_colliding_filename(dir, &presets, filename_hint, &imported_ids)?;
    let dst = dir.join(&saved_file);
    if dst.exists() && is_reparse_or_symlink(&dst) {
        return Err("安全限制：目标外部预设文件为符号链接或重解析点，拒绝覆写".to_string());
    }

    // Clean any stale duplicates of the imported IDs from OTHER safe regular files in `dir`.
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if is_reparse_or_symlink(&p) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.is_file() || meta.len() > MAX_EXTERNAL_FILE_BYTES {
                continue;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.eq_ignore_ascii_case(&saved_file)
                || !name.to_ascii_lowercase().ends_with(".json")
            {
                continue;
            }
            let Ok(raw) = fs::read(&p) else { continue };
            let Ok(existing) = parse_presets_json(&decode_text_bytes(&raw)) else {
                continue;
            };
            let prev_len = existing.len();
            let remaining: Vec<Preset> = existing
                .into_iter()
                .filter(|item| !imported_ids.iter().any(|id| id.eq_ignore_ascii_case(&item.id)))
                .collect();
            if !remaining.is_empty() {
                if remaining.len() < prev_len {
                    let _ = write_presets_file(&p, &remaining);
                }
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }

    write_presets_file(&dst, &presets)?;

    let report = reload_if_active_dir(dir);
    Ok(PresetImportResult {
        imported_ids,
        overridden_builtin_ids,
        saved_file,
        report,
    })
}

pub fn remove_external_preset(dir: &Path, id: &str) -> Result<(bool, PresetLoadReport), String> {
    let target = id.trim();
    if target.is_empty() {
        return Err("预设 ID 不能为空".to_string());
    }
    ensure_safe_presets_dir(dir)?;
    let mut removed = false;
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if is_reparse_or_symlink(&p) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.is_file() || meta.len() > MAX_EXTERNAL_FILE_BYTES {
                continue;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.to_ascii_lowercase().ends_with(".json") {
                continue;
            }
            let Ok(raw) = fs::read(&p) else { continue };
            let Ok(existing) = parse_presets_json(&decode_text_bytes(&raw)) else {
                continue;
            };
            let before = existing.len();
            let remaining: Vec<Preset> = existing
                .into_iter()
                .filter(|item| !item.id.eq_ignore_ascii_case(target))
                .collect();
            if remaining.len() < before {
                removed = true;
                if remaining.is_empty() {
                    fs::remove_file(&p).map_err(|e| format!("删除外部预设文件失败：{e}"))?;
                } else {
                    write_presets_file(&p, &remaining)?;
                }
            }
        }
    }
    let report = reload_if_active_dir(dir);
    Ok((removed, report))
}

/// Builds a clean, privacy-safe, shareable Preset from the user's current Config.
/// Never exports accounts, passwords, user IP/MAC, self-service URL, profiles, or hooks.
pub fn export_config_as_preset(
    cfg: &Config,
    id: &str,
    name: &str,
    campus: &str,
    include_host: bool,
) -> Result<Preset, String> {
    let raw_id = if !id.trim().is_empty() {
        id.trim().to_string()
    } else if !cfg.preset_id.trim().is_empty() {
        cfg.preset_id.trim().to_string()
    } else {
        "custom-campus".to_string()
    };
    let clean_id = sanitize_preset_id(&raw_id);
    let clean_name = if name.trim().is_empty() {
        format!("自定义预设 ({clean_id})")
    } else {
        name.trim().to_string()
    };
    let vendor = match cfg.protocol.as_str() {
        PROTO_SRUN => "Srun",
        PROTO_RUIJIE => "Ruijie",
        PROTO_CUSTOM => "Custom",
        _ => "Dr.COM",
    }
    .to_string();
    let custom_rule = cfg.custom_rule.clone().or_else(|| {
        if cfg.protocol == PROTO_CUSTOM && !cfg.preset_id.is_empty() {
            find(&cfg.preset_id).and_then(|p| p.custom_rule)
        } else {
            None
        }
    });
    let preset = Preset {
        id: clean_id,
        name: clean_name,
        campus: campus.trim().to_string(),
        vendor,
        tier: "community".to_string(),
        protocol: cfg.protocol.clone(),
        portal_scheme: cfg.portal_scheme.clone(),
        portal_host: if include_host {
            cfg.portal_host.clone()
        } else {
            String::new()
        },
        portal_port: cfg.portal_port,
        insecure_tls: cfg.insecure_tls,
        login_method: cfg.login_method,
        account_prefix: cfg.account_prefix.clone(),
        http_method: cfg.http_method.clone(),
        send_ipm: cfg.send_ipm,
        ac_id: cfg.ac_id.clone(),
        ruijie_service: cfg.ruijie_service.clone(),
        js_version: cfg.js_version.clone(),
        carriers: cfg.carriers.clone(),
        custom_rule,
        notes: if include_host {
            String::new()
        } else {
            "由 Halcyon 导出（已隐去门户地址，导入后请填写或自动探测）。".to_string()
        },
        source: String::new(),
        origin: String::new(),
        source_file: String::new(),
    };
    validate_preset(&preset)?;
    Ok(preset)
}

fn write_presets_file(path: &Path, presets: &[Preset]) -> Result<(), String> {
    let mut bytes = if presets.len() == 1 {
        serde_json::to_vec_pretty(&presets[0])
    } else {
        serde_json::to_vec_pretty(presets)
    }
    .map_err(|e| format!("序列化预设失败：{e}"))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_EXTERNAL_FILE_BYTES as usize {
        return Err(format!(
            "序列化后的预设文件体积超过上限（最大 {} KB）",
            MAX_EXTERNAL_FILE_BYTES / 1024
        ));
    }
    atomic_write(path, &bytes, None).map_err(|e| format!("写入外部预设失败：{e}"))
}

fn is_windows_reserved_stem(stem: &str) -> bool {
    matches!(
        stem.to_ascii_lowercase().as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

fn choose_safe_stem(presets: &[Preset], hint: Option<&str>) -> String {
    let mut stem = hint
        .and_then(|h| Path::new(h).file_stem().and_then(|s| s.to_str()))
        .map(sanitize_preset_id)
        .filter(|s| !s.is_empty() && s != "custom-campus")
        .unwrap_or_else(|| {
            if presets.len() == 1 {
                sanitize_preset_id(&presets[0].id)
            } else {
                format!("pack-{}", sanitize_preset_id(&presets[0].id))
            }
        });
    if is_windows_reserved_stem(&stem) {
        stem = format!("preset-{stem}");
    }
    stem
}

fn choose_non_colliding_filename(
    dir: &Path,
    presets: &[Preset],
    hint: Option<&str>,
    imported_ids: &[String],
) -> Result<String, String> {
    let base_stem = choose_safe_stem(presets, hint);
    for attempt in 0..=64usize {
        let candidate = if attempt == 0 {
            format!("{base_stem}.json")
        } else {
            format!("{base_stem}-{}.json", attempt + 1)
        };
        let path = dir.join(&candidate);
        if !path.exists() {
            return Ok(candidate);
        }
        if is_reparse_or_symlink(&path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_EXTERNAL_FILE_BYTES {
            continue;
        }
        // Reuse in-place ONLY when all existing presets in `path` are being replaced by `imported_ids`.
        if let Ok(raw) = fs::read(&path) {
            if let Ok(existing) = parse_presets_json(&decode_text_bytes(&raw)) {
                let all_replaced = existing
                    .iter()
                    .all(|item| imported_ids.iter().any(|id| id.eq_ignore_ascii_case(&item.id)));
                if all_replaced {
                    return Ok(candidate);
                }
            }
        }
    }
    Err("无法为外部预设分配不冲突的文件名，请先清理 presets/ 目录".to_string())
}

fn sanitize_preset_id(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == ' ' || ch == '.') && !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out.truncate(64);
    if out.is_empty() {
        "custom-campus".to_string()
    } else {
        out
    }
}

fn paths_refer_to_same_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn reload_if_active_dir(dir: &Path) -> PresetLoadReport {
    let mut guard = global_registry().write().unwrap_or_else(|e| e.into_inner());
    if guard
        .external_dir()
        .is_some_and(|active| paths_refer_to_same_dir(active, dir))
    {
        guard.reload()
    } else {
        PresetRegistry::with_external_dir(dir).report()
    }
}
