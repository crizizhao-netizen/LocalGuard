use std::{process::{Command, Stdio}, time::{Duration, Instant}};

use serde_json::Value;

use crate::types::{CapabilityInfo, CapabilityStatus, RiskLevel, SecurityEvent};

const QUERY: &str = "*[System[(EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647 or EventID=4720 or EventID=4726)]]";

pub fn map_event_id(id: u32) -> Option<(&'static str, RiskLevel)> {
    match id {
        4624 => Some(("登录成功", RiskLevel::Normal)),
        4625 => Some(("登录失败", RiskLevel::Warning)),
        4634 => Some(("账户注销", RiskLevel::Normal)),
        4647 => Some(("用户发起注销", RiskLevel::Normal)),
        4720 => Some(("创建用户账户", RiskLevel::Danger)),
        4726 => Some(("删除用户账户", RiskLevel::Danger)),
        _ => None,
    }
}

pub fn map_logon_type(code: &str) -> String {
    match code {
        "2" => "2(交互登录)".into(),
        "3" => "3(网络登录)".into(),
        "5" => "5(服务登录)".into(),
        "7" => "7(解锁)".into(),
        "10" => "10(RDP)".into(),
        "11" => "11(缓存交互)".into(),
        other => format!("{other}(其他)"),
    }
}

fn build_event(
    id: u32,
    ts: String,
    account: Option<String>,
    logon_raw: Option<String>,
    source_ip: Option<String>,
) -> Option<SecurityEvent> {
    let (title, level) = map_event_id(id)?;
    let source_ip = source_ip.filter(|s| !s.is_empty() && s != "-");
    let mut evidence = format!("事件 ID {id}（{title}）");
    if let Some(a) = &account { evidence.push_str(&format!(" · 账户 {a}")); }
    if let Some(t) = &logon_raw { evidence.push_str(&format!(" · 登录类型 {}", map_logon_type(t))); }
    if let Some(ip) = &source_ip { evidence.push_str(&format!(" · 来源 {ip}")); }
    let mut resolved_level = level;
    if id == 4624 && logon_raw.as_deref() == Some("10") {
        resolved_level = RiskLevel::Warning;
        evidence.push_str(" · RDP 远程登录需核实");
    }
    Some(SecurityEvent {
        ts,
        event_id: id,
        title: title.into(),
        level: resolved_level,
        account,
        logon_type: logon_raw.as_deref().map(map_logon_type),
        source_ip,
        evidence,
    })
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn extract_between(haystack: &str, start: &str, end: &str) -> Option<String> {
    let pos = haystack.find(start)? + start.len();
    let rest = &haystack[pos..];
    let stop = rest.find(end)?;
    Some(xml_unescape(&rest[..stop]))
}

fn extract_data_value(block: &str, name: &str) -> Option<String> {
    let needle = format!("<Data Name='{name}'>");
    extract_between(block, &needle, "</Data>")
        .or_else(|| extract_between(block, &format!("<Data Name=\"{name}\">"), "</Data>"))
}

/// 解析 wevtutil /f:XML 输出的单个 <Event> 块。
pub fn parse_event_xml(block: &str) -> Option<SecurityEvent> {
    let id: u32 = extract_between(block, "<EventID>", "</EventID>")?.trim().parse().ok()?;
    let ts = extract_between(block, "<TimeCreated SystemTime='", "'")
        .or_else(|| extract_between(block, "<TimeCreated SystemTime=\"", "\""))?;
    let account = extract_data_value(block, "TargetUserName")
        .or_else(|| extract_data_value(block, "SamAccountName"));
    let logon_raw = extract_data_value(block, "LogonType");
    let source_ip = extract_data_value(block, "IpAddress");
    build_event(id, ts, account, logon_raw, source_ip)
}

#[allow(dead_code)] // JSON 解析供单元测试与后续 /f:JSON 回退路径使用
fn extract_field(event: &Value, name: &str) -> Option<String> {
    let data = event.get("EventData")?.get("Data")?;
    match data {
        Value::Array(items) => {
            for item in items {
                if item.get("@Name").and_then(Value::as_str) == Some(name) {
                    if let Some(v) = item.get("#text").or_else(|| item.get("@Value")).and_then(Value::as_str) {
                        return Some(v.to_string());
                    }
                    if let Some(v) = item.as_str() {
                        return Some(v.to_string());
                    }
                }
            }
            None
        }
        Value::Object(map) => map.get(name).and_then(Value::as_str).map(|s| s.to_string()),
        _ => None,
    }
}

/// 兼容 JSON 形式事件解析（便于单元测试）。
#[allow(dead_code)]
pub fn parse_event(value: &Value) -> Option<SecurityEvent> {
    let sys = value.get("System")?;
    let id_val = sys.get("EventID")?;
    let id = match id_val {
        Value::Number(n) => n.as_u64()? as u32,
        Value::String(s) => s.parse::<u32>().ok()?,
        Value::Object(obj) => obj.get("#text")?.as_str()?.parse::<u32>().ok()?,
        _ => return None,
    };
    let ts = sys
        .get("TimeCreated")
        .and_then(|t| t.get("SystemTime").or_else(|| t.get("#attributes").and_then(|a| a.get("SystemTime"))))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let account = extract_field(value, "TargetUserName")
        .or_else(|| extract_field(value, "SamAccountName"));
    let logon_raw = extract_field(value, "LogonType");
    let source_ip = extract_field(value, "IpAddress");
    build_event(id, ts, account, logon_raw, source_ip)
}

fn run_wevtutil() -> Option<String> {
    let mut child = Command::new("wevtutil.exe")
        // 参数固定白名单，不拼接任何用户输入；/f:XML 是 Windows 10/11 支持的格式
        .args(["qe", "Security", &format!("/q:{QUERY}"), "/f:XML", "/c:60", "/rd:true"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    // 事件输出可能超过 Windows 匿名管道缓冲区（约 64KB），必须在等待进程结束前
    // 用独立线程持续读取 stdout，否则子进程会阻塞写入造成超时。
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
        if started.elapsed() >= Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

#[cfg(windows)]
pub fn collect() -> (Vec<SecurityEvent>, CapabilityInfo) {
    match run_wevtutil() {
        Some(output) => {
            let trimmed = output.trim();
            if trimmed.is_empty() {
                return (vec![], CapabilityInfo::limited("安全事件日志为空或需要管理员权限读取"));
            }
            let events: Vec<SecurityEvent> = trimmed
                .split("<Event ")
                .skip(1)
                .filter_map(parse_event_xml)
                .collect();
            if events.is_empty() {
                return (vec![], CapabilityInfo::limited("无法解析安全事件日志输出"));
            }
            (events, CapabilityInfo { status: CapabilityStatus::Full, reason: None })
        }
        None => (
            vec![],
            CapabilityInfo::limited("需要管理员权限读取 Windows Security 事件日志；可在「设置」中按需以管理员身份启动"),
        ),
    }
}

#[cfg(not(windows))]
pub fn collect() -> (Vec<SecurityEvent>, CapabilityInfo) {
    (vec![], CapabilityInfo::unsupported("当前系统不支持 Windows 安全事件日志"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_rdp_logon_event_json() {
        let raw = json!({
            "System": {"EventID": 4624, "TimeCreated": {"SystemTime": "2026-12-29T03:00:00Z"}},
            "EventData": {"Data": [
                {"@Name": "TargetUserName", "#text": "Administrator"},
                {"@Name": "LogonType", "#text": "10"},
                {"@Name": "IpAddress", "#text": "192.168.1.20"}
            ]}
        });
        let e = parse_event(&raw).unwrap();
        assert_eq!(e.event_id, 4624);
        assert_eq!(e.logon_type.as_deref(), Some("10(RDP)"));
        assert_eq!(e.source_ip.as_deref(), Some("192.168.1.20"));
        assert_eq!(e.level, RiskLevel::Warning);
    }

    #[test]
    fn parses_wevtutil_xml_event() {
        let xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625</EventID><TimeCreated SystemTime='2026-12-29T06:30:25.5044627Z'/></System><EventData><Data Name='TargetUserName'>Admin</Data><Data Name='LogonType'>10</Data><Data Name='IpAddress'>10.0.0.8</Data></EventData></Event>";
        let e = parse_event_xml(xml).unwrap();
        assert_eq!(e.event_id, 4625);
        assert_eq!(e.account.as_deref(), Some("Admin"));
        assert_eq!(e.logon_type.as_deref(), Some("10(RDP)"));
        assert_eq!(e.source_ip.as_deref(), Some("10.0.0.8"));
    }

    #[test]
    fn maps_event_ids_and_degrades_without_permission() {
        assert_eq!(map_event_id(4625).unwrap().1, RiskLevel::Warning);
        assert_eq!(map_event_id(4720).unwrap().1, RiskLevel::Danger);
        assert!(map_event_id(9999).is_none());
        let (events, cap) = collect();
        if cap.status != CapabilityStatus::Full {
            assert!(events.is_empty(), "无权限时不得返回模拟事件");
            assert!(cap.reason.unwrap().contains("管理员"));
        }
    }
}
