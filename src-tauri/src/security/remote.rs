use std::{path::PathBuf, time::Duration};

use serde::Deserialize;

use crate::{
    collector::network::ProcessMeta,
    types::{CapabilityInfo, CapabilityStatus, Confidence, RemoteSession, RemoteToolMatch},
};

#[cfg(windows)]
use windows::Win32::System::RemoteDesktop::{WTS_INFO_CLASS, WTSClientProtocolType};

const BUILTIN_RULES: &str = include_str!("../../../rules/remote_tools.json");

#[derive(Debug, Clone, Deserialize)]
pub struct RemoteRule {
    pub id: String,
    pub name: String,
    pub category: String,
    pub confidence: Confidence,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub path_keywords: Vec<String>,
    #[serde(default)]
    pub service_names: Vec<String>,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub advice: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RemoteRulesFile {
    #[allow(dead_code)]
    #[serde(default)]
    version: u32,
    #[serde(default)]
    rules: Vec<RemoteRule>,
}

#[derive(Debug, Clone)]
pub struct RemoteRuleSet {
    pub rules: Vec<RemoteRule>,
    pub source: String,
    pub is_builtin: bool,
    pub load_error: Option<String>,
}

impl RemoteRuleSet {
    pub fn load() -> Self {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(appdata) = std::env::var("APPDATA") {
            candidates.push(PathBuf::from(appdata).join("LocalGuard").join("rules").join("remote_tools.json"));
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("rules").join("remote_tools.json"));
            }
        }
        candidates.push(PathBuf::from("rules").join("remote_tools.json"));

        for path in candidates {
            if path.is_file() {
                match std::fs::read_to_string(&path)
                    .map_err(|e| e.to_string())
                    .and_then(|s| serde_json::from_str::<RemoteRulesFile>(&s).map_err(|e| e.to_string()))
                {
                    Ok(file) if !file.rules.is_empty() => {
                        return Self {
                            rules: file.rules,
                            source: path.to_string_lossy().to_string(),
                            is_builtin: false,
                            load_error: None,
                        };
                    }
                    Ok(_) => {
                        return Self {
                            rules: vec![],
                            source: path.to_string_lossy().to_string(),
                            is_builtin: false,
                            load_error: Some("规则文件为空，未加载任何规则".into()),
                        };
                    }
                    Err(e) => {
                        return Self {
                            rules: vec![],
                            source: path.to_string_lossy().to_string(),
                            is_builtin: false,
                            load_error: Some(format!("规则文件解析失败：{e}")),
                        };
                    }
                }
            }
        }
        let file: RemoteRulesFile = serde_json::from_str(BUILTIN_RULES).unwrap_or(RemoteRulesFile { version: 1, rules: vec![] });
        Self { rules: file.rules, source: "内置规则（rules/remote_tools.json）".into(), is_builtin: true, load_error: None }
    }

    pub fn status(&self) -> CapabilityInfo {
        if let Some(reason) = &self.load_error {
            return CapabilityInfo::limited(format!("{}；已回退为不加载规则，不猜测结果", reason));
        }
        CapabilityInfo {
            status: CapabilityStatus::Full,
            reason: Some(format!("已从 {} 加载 {} 条离线特征规则", self.source, self.rules.len())),
        }
    }
}

fn proc_name_matches(rule_name: &str, proc_name: &str) -> bool {
    let a = rule_name.to_ascii_lowercase();
    let b = proc_name.to_ascii_lowercase();
    let a_stem = a.strip_suffix(".exe").unwrap_or(&a);
    let b_stem = b.strip_suffix(".exe").unwrap_or(&b);
    a == b || a_stem == b_stem || a_stem == b || a == b_stem
}

pub fn match_rules(
    rules: &RemoteRuleSet,
    processes: &std::collections::HashMap<u32, ProcessMeta>,
    services: &[ServiceInfo],
) -> Vec<RemoteToolMatch> {
    let mut matches = Vec::new();
    for rule in &rules.rules {
        for meta in processes.values() {
            let proc_hit = rule.process_names.iter().any(|n| proc_name_matches(n, &meta.name));
            let path_hit = rule.path_keywords.iter().any(|kw| {
                meta.path.as_ref().is_some_and(|p| p.to_lowercase().contains(&kw.to_lowercase()))
            });
            if proc_hit || path_hit {
                matches.push(RemoteToolMatch {
                    rule_id: rule.id.clone(),
                    name: rule.name.clone(),
                    category: rule.category.clone(),
                    confidence: rule.confidence,
                    matched_kind: "process".into(),
                    matched_name: meta.name.clone(),
                    path: meta.path.clone(),
                    evidence: format!("{}；命中进程 {}（{}）", rule.evidence, meta.name,
                        if path_hit { "路径特征" } else { "进程名特征" }),
                    advice: rule.advice.clone(),
                });
            }
        }
        for svc in services {
            if rule.service_names.iter().any(|n| n.eq_ignore_ascii_case(&svc.name)) {
                matches.push(RemoteToolMatch {
                    rule_id: rule.id.clone(),
                    name: rule.name.clone(),
                    category: rule.category.clone(),
                    confidence: rule.confidence,
                    matched_kind: "service".into(),
                    matched_name: svc.name.clone(),
                    path: None,
                    evidence: format!("{}；命中运行中系统服务 {}", rule.evidence, svc.name),
                    advice: rule.advice.clone(),
                });
            }
        }
    }
    matches.sort_by(|a, b| b.confidence_order().cmp(&a.confidence_order()));
    matches
}

impl RemoteToolMatch {
    fn confidence_order(&self) -> u8 {
        match self.confidence {
            Confidence::High => 3,
            Confidence::Medium => 2,
            Confidence::Low => 1,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    #[allow(dead_code)]
    pub display_name: String,
}

#[cfg(windows)]
pub fn running_services() -> (Vec<ServiceInfo>, CapabilityInfo) {
    const SCRIPT: &str = "$s=Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object Name,DisplayName | ConvertTo-Json -Compress";
    match crate::platform::windows::run_readonly_ps(SCRIPT, Duration::from_secs(8)) {
        Some(output) => {
            if let Ok(list) = serde_json::from_str::<Vec<ServiceInfo>>(&output) {
                (list, CapabilityInfo { status: CapabilityStatus::Full, reason: None })
            } else if let Ok(one) = serde_json::from_str::<ServiceInfo>(&output) {
                (vec![one], CapabilityInfo { status: CapabilityStatus::Full, reason: None })
            } else {
                (vec![], CapabilityInfo::limited("无法解析运行中服务列表"))
            }
        }
        None => (vec![], CapabilityInfo::limited("需要管理员权限或当前系统不支持读取系统服务")),
    }
}

#[cfg(not(windows))]
pub fn running_services() -> (Vec<ServiceInfo>, CapabilityInfo) {
    (vec![], CapabilityInfo::unsupported("当前系统不支持 Windows 服务枚举"))
}

pub fn remote_service_matches(services: &[ServiceInfo], cap: CapabilityInfo) -> Vec<RemoteToolMatch> {
    if cap.status != CapabilityStatus::Full {
        return vec![];
    }
    let system_services = [
        ("TermService", "远程桌面服务 (RDP)", "Windows 内置远程桌面服务正在运行；请结合监听端口与活动会话判断暴露面", "若无需远程桌面，请在系统属性中关闭并限制 3389 端口"),
        ("WSMan", "WinRM 远程管理服务", "WinRM 服务正在运行；请核查 5985/5986 监听地址与认证配置", "非必要时停止 WinRM 服务或限制防火墙入站规则"),
        ("sshd", "OpenSSH 服务", "SSH 服务正在运行；请核查 22 端口监听范围与密钥登录配置", "非必要时停止 sshd 并限制入站访问"),
    ];
    let mut out = Vec::new();
    for svc in services {
        if let Some((_, name, evidence, advice)) = system_services.iter().find(|(id, _, _, _)| id.eq_ignore_ascii_case(&svc.name)) {
            out.push(RemoteToolMatch {
                rule_id: format!("svc_{}", svc.name.to_lowercase()),
                name: (*name).into(),
                category: "remote_service".into(),
                confidence: Confidence::High,
                matched_kind: "service".into(),
                matched_name: svc.name.clone(),
                path: None,
                evidence: (*evidence).into(),
                advice: (*advice).into(),
            });
        }
    }
    out
}

#[cfg(windows)]
pub fn remote_sessions() -> (Vec<RemoteSession>, CapabilityInfo) {
    use windows::Win32::System::RemoteDesktop::*;
    unsafe {
        let mut info_ptr: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        if WTSEnumerateSessionsW(None, 0, 1, &mut info_ptr, &mut count).is_err() || info_ptr.is_null() {
            return (vec![], CapabilityInfo::limited("需要管理员权限或当前系统不支持读取 WTS 远程会话"));
        }
        let slice = std::slice::from_raw_parts(info_ptr, count as usize);
        let mut result = Vec::new();
        for item in slice {
            let state = match item.State {
                x if x == WTSActive => "Active",
                x if x == WTSDisconnected => "Disconnected",
                _ => "其他",
            };
            let protocol = query_wts_string(item.SessionId, WTSClientProtocolType)
                .map(|v| match v.as_str() {
                    "0" => "Console".to_string(),
                    "2" => "RDP".to_string(),
                    _ => "其他协议".to_string(),
                })
                .unwrap_or_else(|| "未知".to_string());
            let username = query_wts_string(item.SessionId, WTSUserName);
            let client_name = query_wts_string(item.SessionId, WTSClientName);
            let winstation = if item.pWinStationName.is_null() {
                String::new()
            } else {
                String::from_utf16_lossy(std::slice::from_raw_parts(item.pWinStationName.0, wcslen(item.pWinStationName.0)))
            };
            let is_remote = protocol == "RDP" || (!client_name.as_deref().unwrap_or("").is_empty() && !winstation.eq_ignore_ascii_case("console"));
            result.push(RemoteSession {
                session_id: item.SessionId,
                state: state.into(),
                protocol,
                username,
                client_name,
                is_remote,
                evidence: format!("WTS 会话 {}，状态 {}，协议 {}", item.SessionId, state,
                    if is_remote { "远程" } else { "本地" }),
            });
        }
        WTSFreeMemory(info_ptr as *mut std::ffi::c_void);
        (result, CapabilityInfo { status: CapabilityStatus::Full, reason: None })
    }
}

#[cfg(windows)]
fn wcslen(ptr: *const u16) -> usize {
    let mut n = 0;
    while unsafe { *ptr.add(n) } != 0 {
        n += 1;
        if n > 256 { break; }
    }
    n
}

#[cfg(windows)]
fn query_wts_string(session_id: u32, class: WTS_INFO_CLASS) -> Option<String> {
    use windows::Win32::System::RemoteDesktop::{WTSFreeMemory, WTSQuerySessionInformationW};
    unsafe {
        let mut buf = windows::core::PWSTR::null();
        let mut bytes = 0u32;
        if WTSQuerySessionInformationW(None, session_id, class, &mut buf, &mut bytes).is_err() || buf.is_null() {
            return None;
        }
        let text = if class == WTSClientProtocolType && bytes >= 2 {
            Some((*buf.0).to_string())
        } else {
            let len = (bytes / 2) as usize;
            let units = std::slice::from_raw_parts(buf.0, len);
            let end = units.iter().position(|c| *c == 0).unwrap_or(len);
            Some(String::from_utf16_lossy(&units[..end]))
        };
        WTSFreeMemory(buf.0 as *mut std::ffi::c_void);
        text.filter(|s| !s.is_empty())
    }
}

#[cfg(not(windows))]
pub fn remote_sessions() -> (Vec<RemoteSession>, CapabilityInfo) {
    (vec![], CapabilityInfo::unsupported("当前系统不支持 Windows WTS 会话枚举"))
}

#[cfg(test)]
pub fn rules_match_test_helper(rules: &RemoteRuleSet, proc_name: &str, path: Option<&str>) -> Vec<String> {
    let mut meta = std::collections::HashMap::new();
    meta.insert(1, ProcessMeta { name: proc_name.into(), path: path.map(|s| s.to_string()), signed: None, signer: None });
    match_rules(rules, &meta, &[]).into_iter().map(|m| m.rule_id).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rules_match_known_remote_tools() {
        let set = RemoteRuleSet::load();
        assert!(!set.rules.is_empty(), "内置规则不应为空");
        assert!(rules_match_test_helper(&set, "ToDesk.exe", Some(r"C:\Program Files\ToDesk\ToDesk.exe")).contains(&"todesk".to_string()));
        assert!(rules_match_test_helper(&set, "SunloginClient.exe", None).contains(&"sunlogin".to_string()));
        assert!(rules_match_test_helper(&set, "notepad.exe", Some(r"C:\Windows\System32\notepad.exe")).is_empty());
    }
}
