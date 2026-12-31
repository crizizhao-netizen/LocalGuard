pub mod devices;
pub mod engine;
pub mod events;
pub mod ports;
pub mod remote;

use chrono::{DateTime, Utc};
use rusqlite::Connection;

use crate::{
    collector::network::ProcessMeta,
    types::{
        Confidence, ConnectionItem, PrivacySnapshot, RiskLevel,
    },
};

/// Windows FILETIME（1601-01-01 起的 100ns 计时）转 RFC3339 UTC。
pub fn filetime_to_iso(filetime: u64) -> Option<String> {
    if filetime == 0 {
        return None;
    }
    const UNIX_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    let ticks = filetime.checked_sub(UNIX_EPOCH_DIFF_100NS)?;
    let secs = ticks / 10_000_000;
    let nanos = (ticks % 10_000_000) as u32 * 100;
    DateTime::from_timestamp(secs as i64, nanos).map(|d| d.to_rfc3339())
}

pub fn collect_privacy(
    conn: &Connection,
    rules: &remote::RemoteRuleSet,
    process_meta: &std::collections::HashMap<u32, ProcessMeta>,
    connections: &[ConnectionItem],
    whitelist: &[crate::types::WhitelistItem],
    geoip: &crate::collector::network::GeoIpDb,
) -> crate::error::AppResult<PrivacySnapshot> {
    let (sessions, sessions_cap) = remote::remote_sessions();
    let (services, services_cap) = remote::running_services();
    let remote_tools = remote::match_rules(rules, process_meta, &services);
    let remote_services = remote::remote_service_matches(&services, services_cap);
    let devices = devices::collect();
    let open_ports = ports::collect_open_ports(process_meta, connections, whitelist, geoip, conn)?;
    let (shares, shares_cap) = ports::smb_shares();
    let (events, events_cap) = events::collect();
    let heuristics = engine::heuristic_risks(process_meta, &open_ports);

    let mut alerts_written = 0usize;
    for m in remote_tools.iter().chain(remote_services.iter()) {
        if m.confidence != Confidence::Low {
            let level = if m.confidence == Confidence::High { RiskLevel::Danger } else { RiskLevel::Warning };
            if crate::db::insert_alert_if_cooled(
                conn,
                &format!("privacy_remote_{}", m.rule_id),
                level,
                m.confidence,
                format!("检测到远程控制/屏幕共享特征：{}", m.name),
                &m.evidence,
                &m.advice,
                "privacy",
                900,
            )? {
                alerts_written += 1;
            }
        }
    }
    if sessions.iter().any(|s| s.is_remote) {
        let remote_list: Vec<String> = sessions.iter().filter(|s| s.is_remote).map(|s| format!("会话 {} ({})", s.session_id, s.protocol)).collect();
        if crate::db::insert_alert_if_cooled(
            conn,
            "privacy_rdp_session",
            RiskLevel::Warning,
            Confidence::High,
            "检测到活动远程桌面会话",
            &format!("活动远程会话：{}", remote_list.join("、")),
            "确认是否为本人授权的远程连接；非预期时断开会话并修改账户密码",
            "privacy",
            600,
        )? {
            alerts_written += 1;
        }
    }
    if !devices.webcam_active.is_empty() || !devices.microphone_active.is_empty() {
        let mut parts = Vec::new();
        if !devices.webcam_active.is_empty() { parts.push(format!("摄像头：{}", devices.webcam_active.join("、"))); }
        if !devices.microphone_active.is_empty() { parts.push(format!("麦克风：{}", devices.microphone_active.join("、"))); }
        if crate::db::insert_alert_if_cooled(
            conn,
            "privacy_device_active",
            RiskLevel::Warning,
            Confidence::Medium,
            "敏感外设正在被调用",
            &parts.join("；"),
            "核对对应程序是否为当前正在使用的视频/语音应用；否则关闭其权限或结束进程",
            "privacy",
            600,
        )? {
            alerts_written += 1;
        }
    }
    for e in events.iter().filter(|e| e.event_id == 4624 && e.logon_type.as_deref() == Some("10(RDP)")).take(1) {
        if crate::db::insert_alert_if_cooled(
            conn,
            "privacy_rdp_logon",
            RiskLevel::Warning,
            Confidence::High,
            "安全日志记录到 RDP 远程登录",
            &e.evidence,
            "核对登录时间、账户与来源 IP 是否本人操作",
            "privacy",
            900,
        )? {
            alerts_written += 1;
        }
    }
    for h in &heuristics {
        if h.level == RiskLevel::Warning {
            if crate::db::insert_alert_if_cooled(
                conn,
                &format!("privacy_heuristic_{}", h.id),
                h.level,
                h.confidence,
                &h.title,
                &h.evidence,
                &h.advice,
                "privacy",
                1800,
            )? {
                alerts_written += 1;
            }
        }
    }

    Ok(PrivacySnapshot {
        collected_at: Utc::now().to_rfc3339(),
        remote_sessions: sessions,
        remote_sessions_capability: sessions_cap,
        remote_services,
        remote_tools,
        remote_rules_status: rules.status(),
        devices,
        open_ports,
        shares,
        shares_capability: shares_cap,
        events,
        events_capability: events_cap,
        heuristics,
        alerts_generated: alerts_written,
    })
}
