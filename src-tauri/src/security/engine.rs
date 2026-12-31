use std::collections::HashMap;

use crate::{
    collector::network::ProcessMeta,
    types::{Confidence, HeuristicRisk, OpenPort, RiskLevel},
};

/// 去重冷却判定：同一 rule_id 在 cooldown_secs 内不重复写入告警。
#[cfg(test)]
pub fn cooldown_allows(last_epoch: Option<i64>, now_epoch: i64, cooldown_secs: i64) -> bool {
    match last_epoch {
        None => true,
        Some(last) => now_epoch - last >= cooldown_secs,
    }
}

pub fn heuristic_risks(
    process_meta: &HashMap<u32, ProcessMeta>,
    open_ports: &[OpenPort],
) -> Vec<HeuristicRisk> {
    let mut by_pid: HashMap<u32, Vec<&OpenPort>> = HashMap::new();
    for p in open_ports {
        by_pid.entry(p.pid).or_default().push(p);
    }
    let mut result = Vec::new();
    for (pid, ports) in by_pid {
        let meta = match process_meta.get(&pid) {
            Some(m) if m.signed == Some(false) => m,
            _ => continue,
        };
        let port_desc: Vec<String> = ports.iter().map(|p| format!("{}:{}/{}", p.local_addr, p.local_port, p.protocol)).collect();
        result.push(HeuristicRisk {
            id: format!("unsigned_listener_{pid}"),
            title: format!("无有效签名的监听进程：{}", meta.name),
            confidence: Confidence::Low,
            level: RiskLevel::Warning,
            evidence: format!(
                "进程 {} (PID {}) 无有效数字签名，监听 {}；路径 {}。仅为启发式风险提示，不构成恶意判定",
                meta.name, pid, port_desc.join("、"), meta.path.as_deref().unwrap_or("无法读取")
            ),
            advice: "核实文件路径与发布者；如来源不明，可检查启动项并在确认后结束进程".into(),
        });
    }
    result.sort_by(|a, b| a.title.cmp(&b.title));
    result.truncate(10);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db, types::{AddrKind, CapabilityStatus, ConnectionItem}};
    use rusqlite::Connection;

    #[test]
    fn cooldown_prevents_alert_spam() {
        assert!(cooldown_allows(None, 1000, 600));
        assert!(!cooldown_allows(Some(900), 1000, 600));
        assert!(cooldown_allows(Some(300), 1000, 600));
        assert!(cooldown_allows(Some(999), 1000, 1));
        assert!(!cooldown_allows(Some(999), 1000, 2));
    }

    #[test]
    fn database_alert_dedupe_writes_once_within_cooldown() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("../db/schema.sql")).unwrap();
        let first = db::insert_alert_if_cooled(&conn, "test_rule", RiskLevel::Warning, Confidence::Medium,
            "测试告警", "依据", "建议", "test", 600).unwrap();
        let second = db::insert_alert_if_cooled(&conn, "test_rule", RiskLevel::Warning, Confidence::Medium,
            "测试告警", "依据", "建议", "test", 600).unwrap();
        assert!(first);
        assert!(!second);
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM alerts WHERE rule_id='test_rule'", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn unsigned_listener_heuristic_is_explanatory_not_accusatory() {
        let mut meta = HashMap::new();
        meta.insert(42, ProcessMeta {
            name: "unknown_tool.exe".into(),
            path: Some(r"C:\Temp\unknown_tool.exe".into()),
            signed: Some(false),
            signer: None,
        });
        let c = ConnectionItem {
            pid: 42, process_name: "unknown_tool.exe".into(), process_path: None,
            signed: None, signer: None,
            local_addr: "0.0.0.0".into(), local_port: 8888,
            remote_addr: "0.0.0.0".into(), remote_port: 0,
            protocol: "TCP".into(), state: "LISTEN".into(),
            addr_kind: AddrKind::Unspecified, geo_country: None,
            observed_duration_secs: None, bytes_sent: None, bytes_recv: None,
            whitelisted: false, risk: RiskLevel::Normal, confidence: Confidence::Low,
            evidence: String::new(), advice: String::new(),
        };
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("../db/schema.sql")).unwrap();
        let ports = crate::security::ports::collect_open_ports(&meta, &[c], &[], &crate::collector::network::GeoIpDb::empty(), &conn).unwrap();
        let risks = heuristic_risks(&meta, &ports);
        assert_eq!(risks.len(), 1);
        assert_eq!(risks[0].confidence, Confidence::Low);
        assert!(risks[0].evidence.contains("不构成恶意判定"));
        assert!(risks[0].confidence != Confidence::High);
        let _ = CapabilityStatus::Full;
    }
}
