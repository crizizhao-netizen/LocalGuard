use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    collector::{network::ProcessMeta, Collector},
    error::{AppError, AppResult},
    guard,
    types::{
        BaselineDiff, BaselineDiffItem, BaselineEntry, CapabilityInfo,
        RiskLevel, ScheduledTaskInfo, ServiceEntry, StartupItem, StartupSnapshot,
    },
};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BaselinePayload {
    pub processes: Vec<String>,
    pub listeners: Vec<String>,
    pub startup: Vec<String>,
    pub services: Vec<String>,
    pub tasks: Vec<String>,
    pub unsigned_startup: Vec<String>,
}

fn sha_bytes(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// 按 build_payload 生成的各类条目格式拆出 (身份键, 属性描述)。
/// 注意：不能用第一个 '=' 拆分，进程与启动项条目包含 `:signed=true`，会导致所有条目键碰撞。
fn split_entry(category: &str, s: &str) -> Option<(String, String)> {
    match category {
        "进程" | "启动项" => s
            .rsplit_once(":signed=")
            .map(|(k, v)| (k.to_string(), format!("signed={v}"))),
        "监听端口" => s.split_once('@').map(|(k, v)| (k.to_string(), v.to_string())),
        "系统服务" => s.split_once(':').map(|(k, v)| (k.to_string(), v.to_string())),
        "计划任务" => s.rsplit_once(':').map(|(k, v)| (k.to_string(), v.to_string())),
        _ => None,
    }
}

/// 纯函数：对比两次基线快照，输出新增/消失/变更/无签名可疑新增。
pub fn diff_payloads(before: &BaselinePayload, after: &BaselinePayload) -> BaselineDiff {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unsigned_added = Vec::new();

    let groups: [(&str, &[String], &[String]); 5] = [
        ("进程", &before.processes, &after.processes),
        ("监听端口", &before.listeners, &after.listeners),
        ("启动项", &before.startup, &after.startup),
        ("系统服务", &before.services, &after.services),
        ("计划任务", &before.tasks, &after.tasks),
    ];
    for (category, old, new) in groups {
        let old_map: HashMap<String, String> = old.iter().filter_map(|s| split_entry(category, s)).collect();
        let new_map: HashMap<String, String> = new.iter().filter_map(|s| split_entry(category, s)).collect();
        for (k, v) in &new_map {
            match old_map.get(k) {
                None => {
                    let unsigned = v.contains("signed=false");
                    let item = BaselineDiffItem {
                        category: category.to_string(),
                        key: k.clone(),
                        before: None,
                        after: Some(v.clone()),
                        signed: if unsigned { Some(false) } else if v.contains("signed=true") { Some(true) } else { None },
                        evidence: format!("基线中不存在该{category}，当前新增：{v}"),
                    };
                    if unsigned && (category == "启动项" || category == "进程") {
                        unsigned_added.push(item.clone());
                    }
                    added.push(item);
                }
                Some(old_v) if old_v != v => changed.push(BaselineDiffItem {
                    category: category.to_string(),
                    key: k.clone(),
                    before: Some(old_v.clone()),
                    after: Some(v.clone()),
                    signed: None,
                    evidence: format!("{category}属性发生变化"),
                }),
                _ => {}
            }
        }
        for (k, v) in &old_map {
            if !new_map.contains_key(k) {
                removed.push(BaselineDiffItem {
                    category: category.to_string(),
                    key: k.clone(),
                    before: Some(v.clone()),
                    after: None,
                    signed: None,
                    evidence: format!("基线中存在但当前已消失的{category}"),
                });
            }
        }
    }
    added.sort_by(|a, b| a.category.cmp(&b.category).then(a.key.cmp(&b.key)));
    removed.sort_by(|a, b| a.category.cmp(&b.category).then(a.key.cmp(&b.key)));
    changed.sort_by(|a, b| a.category.cmp(&b.category).then(a.key.cmp(&b.key)));
    unsigned_added.sort_by(|a, b| a.category.cmp(&b.category).then(a.key.cmp(&b.key)));
    BaselineDiff {
        baseline_id: 0,
        baseline_label: String::new(),
        created_at: Utc::now().to_rfc3339(),
        added,
        removed,
        changed,
        unsigned_added,
    }
}

// ===== Windows 注册表启动项枚举与安全修改 =====

#[cfg(windows)]
mod reg {
    use windows::{
        core::{HSTRING, PCWSTR, PWSTR},
        Win32::{
            Foundation::WIN32_ERROR,
            System::Registry::{
                RegCloseKey, RegDeleteValueW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
                RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ,
                KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
            },
        },
    };

    pub const NO_ERROR: u32 = 0;

    pub fn open_key(hive: &str, subkey: &str, write: bool) -> Result<HKEY, String> {
        let root = match hive {
            "HKCU" => HKEY_CURRENT_USER,
            "HKLM" => HKEY_LOCAL_MACHINE,
            _ => return Err("仅允许 HKCU / HKLM".into()),
        };
        let path = HSTRING::from(subkey);
        let mut key = unsafe { std::mem::zeroed() };
        let access = if write { KEY_READ | KEY_SET_VALUE } else { KEY_READ };
        let res: WIN32_ERROR = unsafe { RegOpenKeyExW(root, PCWSTR(path.as_wide().as_ptr()), 0, access, &mut key) };
        if res.0 != NO_ERROR {
            return Err(format!("RegOpenKeyExW 失败 (code={})", res.0));
        }
        Ok(key)
    }

    pub fn enum_values(hive: &str, subkey: &str) -> Result<Vec<(String, String, u32)>, String> {
        let key = open_key(hive, subkey, false)?;
        let mut out = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut name_buf = [0u16; 1024];
            let mut name_len = name_buf.len() as u32;
            let mut kind = 0u32;
            let res: WIN32_ERROR = unsafe {
                RegEnumValueW(
                    key,
                    idx,
                    PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    Some(&mut kind),
                    None,
                    None,
                )
            };
            if res.0 != NO_ERROR {
                break;
            }
            idx += 1;
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if name.is_empty() || kind != REG_SZ.0 && kind != REG_EXPAND_SZ.0 {
                continue;
            }
            if let Ok((value, _)) = read_value(key, &name) {
                out.push((name, value, kind));
            }
        }
        unsafe { let _ = RegCloseKey(key); }
        Ok(out)
    }

    fn read_value(key: HKEY, name: &str) -> Result<(String, u32), String> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = [0u16; 4096];
        let mut len = (buf.len() * 2) as u32;
        let mut kind = REG_VALUE_TYPE(0);
        let res: WIN32_ERROR = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(wide.as_ptr()),
                None,
                Some(&mut kind),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut len),
            )
        };
        if res.0 != NO_ERROR || (kind != REG_SZ && kind != REG_EXPAND_SZ) {
            return Err(format!("RegQueryValueExW 失败 (code={})", res.0));
        }
        let chars = (len as usize / 2).min(buf.len());
        let value = String::from_utf16_lossy(&buf[..chars]).trim_end_matches('\0').to_string();
        Ok((value, kind.0))
    }

    pub fn delete_value(hive: &str, subkey: &str, name: &str) -> Result<(), String> {
        let key = open_key(hive, subkey, true)?;
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let res: WIN32_ERROR = unsafe { RegDeleteValueW(key, PCWSTR(wide.as_ptr())) };
        unsafe { let _ = RegCloseKey(key); }
        if res.0 == NO_ERROR { Ok(()) } else { Err(format!("RegDeleteValueW 失败 (code={})", res.0)) }
    }

    pub fn set_value(hive: &str, subkey: &str, name: &str, value: &str, kind: u32) -> Result<(), String> {
        let key = open_key(hive, subkey, true)?;
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let data: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes: Vec<u8> = data.iter().flat_map(|u| u.to_le_bytes()).collect();
        let res: WIN32_ERROR = unsafe {
            RegSetValueExW(key, PCWSTR(wide.as_ptr()), 0, REG_VALUE_TYPE(kind), Some(&bytes))
        };
        unsafe { let _ = RegCloseKey(key); }
        if res.0 == NO_ERROR { Ok(()) } else { Err(format!("RegSetValueExW 失败 (code={})", res.0)) }
    }
}

#[cfg(not(windows))]
mod reg {
    pub const NO_ERROR: u32 = 0;
    pub fn enum_values(_hive: &str, _subkey: &str) -> Result<Vec<(String, String, u32)>, String> {
        Err("当前系统不支持 Windows 注册表枚举".into())
    }
    pub fn delete_value(_hive: &str, _subkey: &str, _name: &str) -> Result<(), String> {
        Err("当前系统不支持 Windows 注册表修改".into())
    }
    pub fn set_value(_hive: &str, _subkey: &str, _name: &str, _value: &str, _kind: u32) -> Result<(), String> {
        Err("当前系统不支持 Windows 注册表修改".into())
    }
}

const RUN_KEYS: [(&str, &str, &str, &str); 4] = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", "run_hkcu", "HKCU\\...\\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run", "run_hklm", "HKLM\\...\\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "runonce_hkcu", "HKCU\\...\\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "runonce_hklm", "HKLM\\...\\RunOnce"),
];

fn extract_exe_path(command: &str) -> Option<String> {
    let trimmed = command.trim();
    let candidate = if trimmed.starts_with('"') {
        trimmed.trim_start_matches('"').split('"').next().unwrap_or("")
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    };
    let p = PathBuf::from(candidate);
    if !p.as_os_str().is_empty() && p.exists() {
        fs::canonicalize(&p).ok().map(|c| c.to_string_lossy().to_string())
    } else {
        None
    }
}

fn startup_folders() -> Vec<(&'static str, PathBuf)> {
    let mut out = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        out.push(("folder_user", PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup")));
    }
    if let Ok(progdata) = std::env::var("PROGRAMDATA") {
        out.push(("folder_common", PathBuf::from(progdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup")));
    }
    out
}

pub fn collect_startup_snapshot() -> StartupSnapshot {
    let mut items = Vec::new();
    let mut registry_reasons = Vec::new();
    for (hive, subkey, source, location) in RUN_KEYS {
        match reg::enum_values(hive, subkey) {
            Ok(entries) => {
                for (name, command, _) in entries {
                    let path = extract_exe_path(&command);
                    let id = format!("reg:{hive}:{source}:{name}");
                    items.push(StartupItem {
                        risk: RiskLevel::Normal,
                        evidence: format!("注册表 {location} 启动项 {name}（签名状态按需本地校验）"),
                        id,
                        source: source.to_string(),
                        location: format!("{hive}\\{subkey}"),
                        name,
                        command,
                        path,
                        signed: None,
                        signer: None,
                        enabled: true,
                    });
                }
            }
            Err(e) => registry_reasons.push(format!("{hive}\\{subkey}: {e}")),
        }
    }
    let folder_cap = if startup_folders().is_empty() {
        CapabilityInfo::unsupported("无法获取用户/公共 Startup 文件夹路径")
    } else {
        CapabilityInfo::full()
    };
    for (source, dir) in startup_folders() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_e) => {
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".LocalGuardDisabled") {
                continue;
            }
            if !path.is_file() {
                continue;
            }
            items.push(StartupItem {
                id: format!("folder:{source}:{name}"),
                source: source.to_string(),
                location: dir.to_string_lossy().to_string(),
                name,
                command: path.to_string_lossy().to_string(),
                path: Some(path.to_string_lossy().to_string()),
                signed: None,
                signer: None,
                enabled: true,
                risk: RiskLevel::Normal,
                evidence: format!("启动文件夹 {source} 中的文件（签名状态按需本地校验）"),
            });
        }
    }

    let registry_capability = if registry_reasons.is_empty() {
        CapabilityInfo::full()
    } else if items.iter().any(|i| i.source.starts_with("reg:")) {
        CapabilityInfo::limited(format!("部分注册表项不可读：{}", registry_reasons.join("；")))
    } else {
        CapabilityInfo::limited(format!("注册表启动项不可读（需要管理员权限）：{}", registry_reasons.join("；")))
    };

    let (scheduled_tasks, tasks_capability) = collect_scheduled_tasks();
    let (services, services_capability) = collect_services();

    StartupSnapshot {
        collected_at: Utc::now().to_rfc3339(),
        items,
        scheduled_tasks,
        services,
        registry_capability,
        startup_folder_capability: folder_cap,
        tasks_capability,
        services_capability,
        signature_capability: CapabilityInfo::full(),
    }
}

/// 从服务 ImagePath（可能带参数和引号）中提取真实可执行文件绝对路径。
pub fn service_exe_path(image_path: &str) -> Option<String> {
    let p = image_path.trim();
    let token = if p.starts_with('"') {
        p.split('"').nth(1).unwrap_or("")
    } else {
        p.split(' ').find(|s| s.ends_with(".exe") || s.ends_with(".EXE")).unwrap_or("")
    };
    if token.is_empty() {
        return None;
    }
    let candidate = PathBuf::from(token);
    if !candidate.exists() {
        return None;
    }
    fs::canonicalize(&candidate).ok().map(|c| c.to_string_lossy().to_string())
}

/// 限流并发补齐启动项与服务的签名状态（WinTrust 离线校验 + 内存缓存）。
/// 页面首次加载先展示快速清单，再分批调用；基线保存则一次性补齐以保证 diff 准确。
pub fn enrich_startup_snapshot(mut snap: StartupSnapshot) -> StartupSnapshot {
    let mut paths: Vec<String> = snap.items.iter().filter_map(|i| i.path.clone()).collect();
    for s in &snap.services {
        if let Some(ref exe) = s.exe_path {
            paths.push(exe.clone());
        }
    }
    let signatures = crate::platform::signature_cache::verify_bounded(&paths, 4);
    for item in &mut snap.items {
        if let Some(ref p) = item.path {
            if let Some(info) = signatures.get(p) {
                item.signed = info.signed;
                item.signer = info.signer.clone();
            }
        }
        if item.signed == Some(false) {
            item.risk = RiskLevel::Warning;
            item.evidence = format!("{} 中的 {} 未通过数字签名校验", item.location, item.name);
        }
    }
    for s in &mut snap.services {
        if let Some(ref exe) = s.exe_path {
            s.signed = signatures.get(exe).and_then(|i| i.signed);
        }
    }
    snap.signature_capability = CapabilityInfo::full();
    snap
}

pub fn verify_signature_targets(targets: &[crate::types::SignatureTarget]) -> Vec<crate::types::SignatureResult> {
    let paths: Vec<String> = targets.iter().map(|t| t.path.clone()).collect();
    let signatures = crate::platform::signature_cache::verify_bounded(&paths, 4);
    targets.iter().map(|t| {
        let info = signatures.get(&t.path);
        crate::types::SignatureResult {
            kind: t.kind.clone(),
            id: t.id.clone(),
            signed: info.and_then(|i| i.signed),
            signer: info.and_then(|i| i.signer.clone()),
            method: info.map(|i| i.method.clone()).unwrap_or_else(|| "无法校验".into()),
        }
    }).collect()
}

fn run_readonly_ps(script: &str, timeout: Duration) -> Option<String> {
    let wrapped = format!("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {script}");
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &wrapped])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        use std::io::Read;
        stdout.read_to_end(&mut bytes).ok()?;
        Some(bytes)
    });
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().ok().flatten() {
            if !status.success() {
                let _ = child.wait();
                return None;
            }
            let bytes = reader.join().ok()??;
            return Some(String::from_utf8_lossy(&bytes).to_string());
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawTask {
    task_name: String,
    task_path: String,
    state: Option<String>,
    author: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawService {
    name: String,
    display_name: Option<String>,
    state: Option<String>,
    start_mode: Option<String>,
    path_name: Option<String>,
}

fn parse_json_list<T: for<'de> Deserialize<'de>>(text: &str) -> Vec<T> {
    let t = text.trim();
    if t.is_empty() { return vec![]; }
    serde_json::from_str::<Vec<T>>(t)
        .or_else(|_| serde_json::from_str::<T>(t).map(|v| vec![v]))
        .unwrap_or_default()
}

#[cfg(windows)]
fn collect_scheduled_tasks() -> (Vec<ScheduledTaskInfo>, CapabilityInfo) {
    const SCRIPT: &str = "$x=Get-ScheduledTask -ErrorAction Stop | Select-Object TaskName,TaskPath,State,Author | ConvertTo-Json -Compress; if (-not $x) { Write-Output '[]' } else { Write-Output $x }";
    match run_readonly_ps(SCRIPT, Duration::from_secs(12)) {
        Some(out) => {
            let raw: Vec<RawTask> = parse_json_list(&out);
            if raw.is_empty() {
                (vec![], CapabilityInfo::limited("计划任务列表为空或无法解析（需要管理员权限）"))
            } else {
                let tasks = raw.into_iter().map(|t| ScheduledTaskInfo {
                    name: t.task_name,
                    task_path: t.task_path,
                    state: t.state.unwrap_or_else(|| "未知".into()),
                    author: t.author,
                }).collect();
                (tasks, CapabilityInfo::full())
            }
        }
        None => (vec![], CapabilityInfo::limited("无法读取计划任务详情：需要管理员权限或当前系统不支持 Get-ScheduledTask")),
    }
}

#[cfg(not(windows))]
fn collect_scheduled_tasks() -> (Vec<ScheduledTaskInfo>, CapabilityInfo) {
    (vec![], CapabilityInfo::unsupported("当前系统不支持 Windows 计划任务"))
}

#[cfg(windows)]
fn collect_services() -> (Vec<ServiceEntry>, CapabilityInfo) {
    const SCRIPT: &str = "$x=Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName | ConvertTo-Json -Compress; if (-not $x) { Write-Output '[]' } else { Write-Output $x }";
    match run_readonly_ps(SCRIPT, Duration::from_secs(10)) {
        Some(out) => {
            let raw: Vec<RawService> = parse_json_list(&out);
            if raw.is_empty() {
                (vec![], CapabilityInfo::limited("服务列表为空或无法解析（需要管理员权限）"))
            } else {
                let services = raw.into_iter().map(|s| {
                    let path = s.path_name.as_deref().map(|p| p.trim().trim_matches('"').to_string());
                    ServiceEntry {
                        name: s.name,
                        display_name: s.display_name.unwrap_or_default(),
                        status: s.state.unwrap_or_else(|| "未知".into()),
                        start_type: s.start_mode.unwrap_or_else(|| "未知".into()),
                        exe_path: path.as_deref().and_then(service_exe_path),
                        path,
                        signed: None,
                    }
                }).collect();
                (services, CapabilityInfo::full())
            }
        }
        None => (vec![], CapabilityInfo::limited("无法读取系统服务详情：需要管理员权限或当前系统不支持 Win32_Service")),
    }
}

#[cfg(not(windows))]
fn collect_services() -> (Vec<ServiceEntry>, CapabilityInfo) {
    (vec![], CapabilityInfo::unsupported("当前系统不支持 Windows 服务枚举"))
}

// ===== 启动项禁用/启用（修改前原状态存入 audit_log.detail 支持回滚） =====

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RollbackInfo {
    kind: String,
    original_value: Option<String>,
    value_kind: Option<u32>,
    original_name: Option<String>,
}

fn parse_startup_id(id: &str) -> AppResult<(String, String)> {
    if let Some(rest) = id.strip_prefix("reg:") {
        let parts: Vec<&str> = rest.splitn(3, ':').collect();
        if parts.len() == 3 {
            let hive = parts[0];
            let source = parts[1];
            let key = RUN_KEYS.iter().find(|(h, _, s, _)| *h == hive && *s == source)
                .ok_or_else(|| AppError::InvalidArg("启动项来源不在允许白名单内".into()))?;
            if parts[2].is_empty() || parts[2].contains(['\\', '/', ':']) {
                return Err(AppError::InvalidArg("启动项名称非法".into()));
            }
            return Ok((format!("{hive}:{}:{}", key.1, parts[2]), format!("reg|{hive}|{}|{}", key.1, parts[2])));
        }
    }
    if let Some(rest) = id.strip_prefix("folder:") {
        let (source, name) = rest.split_once(':').ok_or_else(|| AppError::InvalidArg("启动项 ID 格式错误".into()))?;
        let dir = startup_folders().into_iter().find(|(s, _)| *s == source)
            .map(|(_, p)| p)
            .ok_or_else(|| AppError::InvalidArg("启动文件夹不在允许白名单内".into()))?;
        if name.is_empty() || name.contains(['\\', '/', ':']) || name.contains("..") {
            return Err(AppError::InvalidArg("启动文件名非法".into()));
        }
        return Ok((dir.join(name).to_string_lossy().to_string(), format!("folder|{source}|{name}")));
    }
    Err(AppError::InvalidArg("无法识别的启动项 ID".into()))
}

pub fn toggle_startup(conn: &Connection, id: &str, enable: bool, token: &str) -> AppResult<String> {
    let action = if enable { "enable_startup" } else { "disable_startup" };
    state_verify_token(conn, token, action, id)?;
    let (target, spec) = parse_startup_id(id)?;
    let parts: Vec<&str> = spec.split('|').collect();
    let result = match parts.as_slice() {
        ["reg", hive, subkey, name] => {
            if enable {
                let detail = guard::last_audit_detail_for(conn, "disable_startup", id)?
                    .and_then(|a| a.detail)
                    .and_then(|d| serde_json::from_str::<RollbackInfo>(&d).ok())
                    .ok_or_else(|| AppError::InvalidArg("未找到该启动项的原值备份，无法安全启用".into()))?;
                reg::set_value(hive, subkey, name, detail.original_value.as_deref().unwrap_or(""), detail.value_kind.unwrap_or(1))
                    .map_err(AppError::Collector)?;
                format!("已从审计备份恢复注册表启动项 {name}")
            } else {
                let values = reg::enum_values(hive, subkey).map_err(AppError::Collector)?;
                let (_, original, kind) = values.into_iter().find(|(n, _, _)| n == *name)
                    .ok_or_else(|| AppError::Collector("启动项已不存在，无法禁用".into()))?;
                let rollback = RollbackInfo { kind: "registry".into(), original_value: Some(original), value_kind: Some(kind), original_name: None };
                reg::delete_value(hive, subkey, name).map_err(AppError::Collector)?;
                format!("已禁用注册表启动项 {name}；回滚信息已存入 audit_log：{}", serde_json::to_string(&rollback)?)
            }
        }
        ["folder", _source, name] => {
            let path = PathBuf::from(&target);
            let disabled_name = format!("{name}.LocalGuardDisabled");
            let disabled_path = path.with_file_name(&disabled_name);
            if enable {
                if !disabled_path.exists() {
                    return Err(AppError::Collector("未找到已禁用的启动文件，无法启用".into()));
                }
                fs::rename(&disabled_path, &path)?;
                format!("已恢复启动文件 {name}")
            } else {
                if !path.exists() {
                    return Err(AppError::Collector("启动文件已不存在，无法禁用".into()));
                }
                let rollback = RollbackInfo { kind: "folder".into(), original_value: None, value_kind: None, original_name: Some(name.to_string()) };
                fs::rename(&path, &disabled_path)?;
                format!("已将启动文件 {name} 重命名为 {disabled_name}；回滚信息：{}", serde_json::to_string(&rollback)?)
            }
        }
        _ => return Err(AppError::InvalidArg("启动项类型非法".into())),
    };
    guard::audit(conn, action, id, "success", Some(&result))?;
    Ok(result)
}

fn state_verify_token(conn: &Connection, token: &str, action: &str, target: &str) -> AppResult<()> {
    crate::TOKEN_STORE.verify(token, action, target)?;
    let _ = conn;
    Ok(())
}

// ===== 系统基线快照与对比 =====

pub fn build_payload() -> BaselinePayload {
    let mut payload = BaselinePayload::default();
    let procs = Collector::new().sample_processes();
    for p in procs {
        let signed = p.signed.unwrap_or(false);
        payload.processes.push(format!("{}@{}:signed={}", p.name, p.path.unwrap_or_default(), signed));
    }
    let meta: HashMap<u32, ProcessMeta> = HashMap::new();
    let mut net = crate::collector::network::NetworkCollector::default();
    let conn = match rusqlite::Connection::open_in_memory() {
        Ok(c) => c,
        Err(_) => return payload,
    };
    let geoip = crate::collector::network::GeoIpDb::empty();
    if let Ok(snap) = net.collect(&geoip, &[], &meta, &conn, false) {
        for c in snap.connections.iter().filter(|c| c.state == "LISTEN") {
            payload.listeners.push(format!("{}:{}@{}", c.local_addr, c.local_port, c.process_name));
        }
    }
    let startup = enrich_startup_snapshot(collect_startup_snapshot());
    for item in startup.items {
        payload.startup.push(format!("{}:signed={:?}|{}", item.id, item.signed, item.command));
        if item.signed == Some(false) {
            payload.unsigned_startup.push(item.id.clone());
        }
    }
    for s in startup.services {
        payload.services.push(format!("{}:{}|{}", s.name, s.status, s.start_type));
    }
    for t in startup.scheduled_tasks {
        payload.tasks.push(format!("{}\\{}:{}", t.task_path, t.name, t.state));
    }
    payload
}

pub fn save_baseline(conn: &Connection, label: &str) -> AppResult<BaselineEntry> {
    let trimmed = label.trim();
    if trimmed.is_empty() || trimmed.len() > 80 {
        return Err(AppError::InvalidArg("基线名称不能为空且不超过 80 字符".into()));
    }
    let payload = build_payload();
    let json = serde_json::to_string(&payload)?;
    let hash = sha_bytes(&json);
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO baseline_snapshots (ts, kind, label, payload_json, sha256) VALUES (?1, 'full', ?2, ?3, ?4)",
        params![now, trimmed, json, hash],
    )?;
    let id = conn.last_insert_rowid();
    guard::audit(conn, "save_baseline", trimmed, "success", Some(&format!("items={}, sha256={}", payload.processes.len() + payload.listeners.len() + payload.startup.len() + payload.services.len() + payload.tasks.len(), hash)))?;
    Ok(BaselineEntry {
        id,
        label: trimmed.to_string(),
        created_at: now,
        sha256: hash,
        item_count: payload.processes.len() + payload.listeners.len() + payload.startup.len() + payload.services.len() + payload.tasks.len(),
    })
}

pub fn list_baselines(conn: &Connection) -> AppResult<Vec<BaselineEntry>> {
    let mut stmt = conn.prepare("SELECT id, label, ts, sha256, payload_json FROM baseline_snapshots ORDER BY id DESC")?;
    let rows = stmt.query_map([], |r| {
        let json: String = r.get(4)?;
        let count = serde_json::from_str::<BaselinePayload>(&json)
            .map(|p| p.processes.len() + p.listeners.len() + p.startup.len() + p.services.len() + p.tasks.len())
            .unwrap_or(0);
        Ok(BaselineEntry { id: r.get(0)?, label: r.get(1)?, created_at: r.get(2)?, sha256: r.get(3)?, item_count: count })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>().map_err(Into::into)
}

pub fn delete_baseline(conn: &Connection, id: i64, token: &str) -> AppResult<()> {
    state_verify_token(conn, token, "delete_baseline", &id.to_string())?;
    let label: String = conn.query_row("SELECT label FROM baseline_snapshots WHERE id = ?1", params![id], |r| r.get(0))
        .optional()?
        .ok_or_else(|| AppError::InvalidArg("基线不存在".into()))?;
    conn.execute("DELETE FROM baseline_snapshots WHERE id = ?1", params![id])?;
    guard::audit(conn, "delete_baseline", &format!("{id}:{label}"), "success", None)?;
    Ok(())
}

pub fn compare_baseline(conn: &Connection, id: i64) -> AppResult<BaselineDiff> {
    let (label, created_at, json, stored_hash): (String, String, String, String) = conn
        .query_row("SELECT label, ts, payload_json, sha256 FROM baseline_snapshots WHERE id = ?1", params![id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()?
        .ok_or_else(|| AppError::InvalidArg("基线不存在".into()))?;
    if sha_bytes(&json) != stored_hash {
        return Err(AppError::Collector("基线内容哈希校验失败，拒绝对比".into()));
    }
    let before: BaselinePayload = serde_json::from_str(&json)?;
    let after = build_payload();
    let mut diff = diff_payloads(&before, &after);
    diff.baseline_id = id;
    diff.baseline_label = label;
    diff.created_at = created_at;
    Ok(diff)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::CapabilityStatus;

    #[test]
    fn diff_detects_added_removed_changed_and_unsigned() {
        let before = BaselinePayload {
            processes: vec!["chrome.exe@C:\\chrome.exe:signed=true".into(), "old.exe@C:\\old.exe:signed=true".into()],
            listeners: vec!["127.0.0.1:8080@node.exe".into()],
            startup: vec!["reg:HKCU:run_hkcu:OneDrive:signed=true|OneDrive.exe".into()],
            services: vec!["Spooler:Running|Auto".into()],
            tasks: vec!["\\Microsoft\\X:Ready".into()],
            unsigned_startup: vec![],
        };
        let after = BaselinePayload {
            processes: vec!["chrome.exe@C:\\chrome.exe:signed=true".into(), "new.exe@C:\\new.exe:signed=false".into()],
            listeners: vec!["127.0.0.1:8080@python.exe".into()],
            startup: vec!["reg:HKCU:run_hkcu:OneDrive:signed=true|OneDrive.exe".into(), "reg:HKCU:run_hkcu:Strange:signed=false|Strange.exe".into()],
            services: vec!["Spooler:Stopped|Auto".into()],
            tasks: vec!["\\Microsoft\\X:Ready".into()],
            unsigned_startup: vec!["reg:HKCU:run_hkcu:Strange".into()],
        };
        let diff = diff_payloads(&before, &after);
        assert_eq!(diff.added.len(), 2);
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.changed.len(), 2);
        assert_eq!(diff.unsigned_added.len(), 2);
        assert_eq!(diff.unsigned_added[0].category, "启动项");
        assert_eq!(diff.unsigned_added[1].category, "进程");
    }

    #[test]
    fn startup_id_parser_rejects_non_whitelist_sources() {
        assert!(parse_startup_id("reg:HKLM:evil_run:foo").is_err());
        assert!(parse_startup_id("reg:HKCU:run_hkcu:..\\bad").is_err());
        assert!(parse_startup_id("folder:unknown:foo.lnk").is_err());
        assert!(parse_startup_id("reg:HKCU:run_hkcu:OneDrive").is_ok());
    }

    #[test]
    fn registry_scan_reads_real_startup_items_without_fabrication() {
        let t0 = std::time::Instant::now();
        let snap = collect_startup_snapshot();
        let fast_ms = t0.elapsed().as_millis();
        assert!(snap.items.iter().all(|i| i.signed.is_none()), "快速清单不应在关键路径做签名校验");
        if snap.registry_capability.status != CapabilityStatus::Full {
            assert!(snap.registry_capability.reason.is_some());
        }
        assert!(snap.items.iter().all(|i| !i.id.is_empty()));
        println!("真实启动项: {} / 计划任务 {} / 服务 {} | 快速清单 {} ms | 任务能力 {:?} {:?}",
            snap.items.len(), snap.scheduled_tasks.len(), snap.services.len(), fast_ms,
            snap.tasks_capability.status, snap.tasks_capability.reason);

        let t1 = std::time::Instant::now();
        let enriched = enrich_startup_snapshot(snap.clone());
        let enrich_ms = t1.elapsed().as_millis();
        let t2 = std::time::Instant::now();
        let _cached = enrich_startup_snapshot(snap);
        let cached_ms = t2.elapsed().as_millis();
        let (entries, hits, misses) = crate::platform::signature_cache::stats();
        println!("签名补齐: 冷校验 {} ms / 缓存命中 {} ms | 缓存条目 {} 命中 {} 未命中 {} | 已签名启动项 {} 服务 {}",
            enrich_ms, cached_ms, entries, hits, misses,
            enriched.items.iter().filter(|i| i.signed == Some(true)).count(),
            enriched.services.iter().filter(|s| s.signed == Some(true)).count());
        assert!(cached_ms <= enrich_ms + 500, "缓存复用不应明显慢于冷校验");
        assert!(hits > 0, "重复签名校验应命中内存缓存");
    }
}
