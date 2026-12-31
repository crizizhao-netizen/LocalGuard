use chrono::{Local, Utc};
use rusqlite::{params, Connection, OptionalExtension};

use crate::{
    error::{AppError, AppResult},
    types::{HistoryResponse, MetricPoint, ProcessInfo, ResourceSnapshot},
};

const SCHEMA: &str = include_str!("schema.sql");

pub fn init(db_path: &std::path::Path, retention_days: u64) -> AppResult<Connection> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(db_path)?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=3000;")?;
    conn.execute_batch(SCHEMA)?;
    ensure_column(&conn, "alerts", "confidence", "TEXT NOT NULL DEFAULT 'medium'")?;
    ensure_column(&conn, "alerts", "source", "TEXT NOT NULL DEFAULT 'system'")?;
    ensure_column(&conn, "connections", "observed_duration_secs", "INTEGER")?;
    seed_default_rules(&conn)?;
    purge_older_than(&conn, retention_days)?;
    Ok(conn)
}

pub const DEFAULT_ALERT_RULES: [(&str, &str, f64, i64, i64, &str); 6] = [
    ("cpu_high", "CPU 持续高负载", 90.0, 60, 600, "warning"),
    ("mem_high", "内存持续高占用", 90.0, 120, 600, "warning"),
    ("unsigned_public_outbound", "无签名进程公网外联数", 1.0, 0, 600, "warning"),
    ("high_churn", "单采样周期高频新建连接", 20.0, 0, 600, "warning"),
    ("rdp_or_remote_tool", "远控软件或 RDP 活动", 1.0, 0, 900, "danger"),
    ("disk_low", "系统盘剩余空间低于百分比", 10.0, 0, 1800, "danger"),
];

fn seed_default_rules(conn: &Connection) -> AppResult<()> {
    let now = Utc::now().to_rfc3339();
    for (id, name, threshold, duration, cooldown, level) in DEFAULT_ALERT_RULES {
        conn.execute(
            "INSERT OR IGNORE INTO alert_rules
             (id, name, enabled, threshold, duration_secs, cooldown_secs, level, updated_at)
             VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7)",
            params![id, name, threshold, duration, cooldown, level, now],
        )?;
    }
    Ok(())
}

pub fn get_alert_rules(conn: &Connection) -> AppResult<Vec<crate::types::AlertRule>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, enabled, threshold, duration_secs, cooldown_secs, level, updated_at
         FROM alert_rules ORDER BY id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(crate::types::AlertRule {
            id: r.get(0)?,
            name: r.get(1)?,
            enabled: r.get::<_, i64>(2)? != 0,
            threshold: r.get(3)?,
            duration_secs: r.get(4)?,
            cooldown_secs: r.get(5)?,
            level: match r.get::<_, String>(6)?.as_str() {
                "danger" => crate::types::RiskLevel::Danger,
                "normal" => crate::types::RiskLevel::Normal,
                _ => crate::types::RiskLevel::Warning,
            },
            updated_at: r.get(7)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>().map_err(Into::into)
}

pub fn update_alert_rule(conn: &Connection, rule: &crate::types::AlertRule) -> AppResult<()> {
    let allowed = DEFAULT_ALERT_RULES.iter().any(|(id, _, _, _, _, _)| *id == rule.id);
    if !allowed {
        return Err(AppError::InvalidArg("不允许修改未知告警规则".into()));
    }
    if !rule.threshold.is_finite() || rule.threshold < 0.0 || rule.threshold > 100_000.0 {
        return Err(AppError::InvalidArg("阈值超出允许范围".into()));
    }
    if !(0..=3600).contains(&rule.duration_secs) || !(30..=86400).contains(&rule.cooldown_secs) {
        return Err(AppError::InvalidArg("持续时间或冷却窗口超出允许范围".into()));
    }
    let level = serde_json::to_value(rule.level)?.as_str().unwrap_or("warning").to_string();
    conn.execute(
        "UPDATE alert_rules SET enabled=?2, threshold=?3, duration_secs=?4, cooldown_secs=?5, level=?6, updated_at=?7
         WHERE id=?1",
        params![
            rule.id,
            if rule.enabled { 1 } else { 0 },
            rule.threshold,
            rule.duration_secs,
            rule.cooldown_secs,
            level,
            Utc::now().to_rfc3339(),
        ],
    )?;
    Ok(())
}

pub fn get_alerts_filtered(
    conn: &Connection,
    limit: usize,
    level: Option<&str>,
    unread_only: bool,
) -> AppResult<Vec<crate::types::AlertItem>> {
    let mut sql = String::from(
        "SELECT id, ts, ts_epoch, rule_id, level, confidence, title, evidence, advice, source, acknowledged
         FROM alerts WHERE 1=1",
    );
    let mut binds: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    if let Some(l) = level {
        if ["normal", "warning", "danger"].contains(&l) {
            sql.push_str(" AND level = ?");
            binds.push(Box::new(l.to_string()));
        }
    }
    if unread_only {
        sql.push_str(" AND acknowledged = 0");
    }
    sql.push_str(" ORDER BY ts_epoch DESC, id DESC LIMIT ?");
    binds.push(Box::new(limit as i64));
    let params = rusqlite::params_from_iter(binds.iter().map(|b| b.as_ref()));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params, |r| {
        let lvl: String = r.get(4)?;
        let conf: String = r.get(5)?;
        Ok(crate::types::AlertItem {
            id: r.get(0)?,
            ts: r.get(1)?,
            ts_epoch: r.get(2)?,
            rule_id: r.get(3)?,
            level: match lvl.as_str() {
                "danger" => crate::types::RiskLevel::Danger,
                "warning" => crate::types::RiskLevel::Warning,
                _ => crate::types::RiskLevel::Normal,
            },
            confidence: match conf.as_str() {
                "high" => crate::types::Confidence::High,
                "low" => crate::types::Confidence::Low,
                _ => crate::types::Confidence::Medium,
            },
            title: r.get(6)?,
            evidence: r.get(7)?,
            advice: r.get(8)?,
            source: r.get(9)?,
            acknowledged: r.get::<_, i64>(10)? != 0,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>().map_err(Into::into)
}

pub fn acknowledge_alerts(conn: &Connection, ids: &[i64], acknowledged: bool) -> AppResult<usize> {
    let tx = conn.unchecked_transaction()?;
    let mut count = 0;
    {
        let mut stmt = tx.prepare("UPDATE alerts SET acknowledged = ?1 WHERE id = ?2")?;
        let val = if acknowledged { 1 } else { 0 };
        for id in ids {
            count += stmt.execute(params![val, id])?;
        }
    }
    tx.commit()?;
    Ok(count)
}

pub fn get_audit_logs(conn: &Connection, limit: usize) -> AppResult<Vec<crate::types::AuditLogItem>> {
    let mut stmt = conn.prepare(
        "SELECT id, ts, action, target, operator, result, detail
         FROM audit_log ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit as i64], |r| {
        Ok(crate::types::AuditLogItem {
            id: r.get(0)?,
            ts: r.get(1)?,
            action: r.get(2)?,
            target: r.get(3)?,
            operator: r.get(4)?,
            result: r.get(5)?,
            detail: r.get(6)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>().map_err(Into::into)
}

pub fn maintenance_counts(conn: &Connection) -> AppResult<crate::types::MaintenanceCounts> {
    let count = |table: &str| -> AppResult<usize> {
        Ok(conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?)
    };
    Ok(crate::types::MaintenanceCounts {
        metric_samples: count("metric_samples")?,
        process_snapshots: count("process_snapshots")?,
        connections: count("connections")?,
        alerts: count("alerts")?,
        audit_log: count("audit_log")?,
        maintenance_records: count("maintenance_records")?,
    })
}

pub fn insert_maintenance_record(
    conn: &Connection,
    action: &str,
    target: &str,
    bytes_affected: u64,
    detail: Option<&str>,
) -> AppResult<()> {
    conn.execute(
        "INSERT INTO maintenance_records (ts, action, target, bytes_affected, detail)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![Utc::now().to_rfc3339(), action, target, bytes_affected as i64, detail],
    )?;
    Ok(())
}

fn ensure_column(conn: &Connection, table: &str, column: &str, definition: &str) -> AppResult<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let names: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !names.iter().any(|n| n == column) {
        conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"), [])?;
    }
    Ok(())
}

pub fn insert_audit(
    conn: &Connection,
    action: &str,
    target: &str,
    operator: &str,
    result: &str,
    detail: Option<&str>,
) -> AppResult<()> {
    let now = Utc::now();
    conn.execute(
        "INSERT INTO audit_log (ts, ts_epoch, action, target, operator, result, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![now.to_rfc3339(), now.timestamp(), action, target, operator, result, detail],
    )?;
    Ok(())
}

pub fn purge_older_than(conn: &Connection, retention_days: u64) -> AppResult<u64> {
    let cutoff = Utc::now().timestamp() - (retention_days as i64) * 86400;
    let mut removed = 0u64;
    for table in ["metric_samples", "process_snapshots", "connections", "alerts", "audit_log"] {
        let sql = format!("DELETE FROM {table} WHERE ts_epoch < ?1");
        removed += conn.execute(&sql, params![cutoff])? as u64;
    }
    Ok(removed)
}

pub fn insert_sample(conn: &Connection, r: &ResourceSnapshot) -> AppResult<()> {
    let now = Utc::now();
    let ts = now.to_rfc3339();
    let epoch = now.timestamp();
    let mem_pct = if r.memory.total_bytes > 0 {
        (r.memory.used_bytes as f64 / r.memory.total_bytes as f64 * 100.0) as f32
    } else {
        0.0
    };
    conn.execute(
        "INSERT INTO metric_samples (ts, ts_epoch, cpu_pct, mem_pct, disk_read_bps, disk_write_bps, net_rx_bps, net_tx_bps)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            ts,
            epoch,
            r.cpu.total_pct,
            mem_pct,
            r.disk.read_bytes_per_sec as i64,
            r.disk.write_bytes_per_sec as i64,
            r.network.rx_bytes_per_sec as i64,
            r.network.tx_bytes_per_sec as i64,
        ],
    )?;
    Ok(())
}

pub fn insert_process_batch(conn: &Connection, processes: &[ProcessInfo]) -> AppResult<()> {
    let now = Utc::now();
    let ts = now.to_rfc3339();
    let epoch = now.timestamp();
    let tx = conn.unchecked_transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO process_snapshots
             (ts, ts_epoch, pid, parent_pid, name, path, cmdline, cpu_pct, mem_bytes,
              disk_read_bps, disk_write_bps, run_time_secs, signed, signer, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?;
        for p in processes {
            stmt.execute(params![
                ts,
                epoch,
                p.pid as i64,
                p.parent_pid.map(|v| v as i64),
                p.name,
                p.path,
                p.cmdline,
                p.cpu_pct,
                p.mem_bytes as i64,
                p.disk_read_bytes_per_sec as i64,
                p.disk_write_bytes_per_sec as i64,
                p.run_time_secs as i64,
                p.signed.map(|v| if v { 1 } else { 0 }),
                p.signer,
                p.status,
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub fn sample_count(conn: &Connection) -> AppResult<u64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM metric_samples", [], |row| row.get(0))?)
}

pub const HISTORY_CONFIG: [(&str, u64, i64); 3] = [
    ("1h", 2, 3600),
    ("24h", 60, 86400),
    ("7d", 300, 604800),
];

pub fn history_config(range: &str) -> AppResult<(u64, i64)> {
    HISTORY_CONFIG
        .iter()
        .find(|(r, _, _)| *r == range)
        .map(|(_, bucket, window)| (*bucket, *window))
        .ok_or_else(|| AppError::InvalidArg("range 仅支持 1h / 24h / 7d".into()))
}

pub fn query_history(conn: &Connection, range: &str) -> AppResult<HistoryResponse> {
    let (bucket_secs, window_secs) = history_config(range)?;
    let cutoff = Utc::now().timestamp() - window_secs;
    let mut stmt = conn.prepare(
        "SELECT (ts_epoch / ?1) * ?1 AS bucket_epoch,
                MIN(ts) AS first_ts,
                AVG(cpu_pct) AS cpu_pct,
                AVG(mem_pct) AS mem_pct,
                AVG(disk_read_bps) AS disk_read_bps,
                AVG(disk_write_bps) AS disk_write_bps,
                AVG(net_rx_bps) AS net_rx_bps,
                AVG(net_tx_bps) AS net_tx_bps,
                MAX(cpu_pct) AS peak_cpu,
                MAX(net_tx_bps) AS peak_tx
         FROM metric_samples
         WHERE ts_epoch >= ?2
         GROUP BY bucket_epoch
         ORDER BY bucket_epoch ASC",
    )?;
    let rows = stmt.query_map(params![bucket_secs as i64, cutoff], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, f64>(2)?,
            row.get::<_, f64>(3)?,
            row.get::<_, f64>(4)?,
            row.get::<_, f64>(5)?,
            row.get::<_, f64>(6)?,
            row.get::<_, f64>(7)?,
            row.get::<_, f64>(8)?,
            row.get::<_, f64>(9)?,
        ))
    })?;

    let mut points = Vec::new();
    let mut peak_cpu = 0f32;
    let mut peak_tx = 0u64;
    let mut has_data = false;
    for row in rows {
        let (bucket_epoch, first_ts, cpu, mem, dr, dw, rx, tx, p_cpu, p_tx) = row?;
        has_data = true;
        peak_cpu = peak_cpu.max(p_cpu as f32);
        peak_tx = peak_tx.max(p_tx as u64);
        let label = if range == "7d" {
            chrono::DateTime::from_timestamp(bucket_epoch, 0)
                .map(|dt| dt.with_timezone(&Local).format("%m-%d %H:%M").to_string())
                .unwrap_or(first_ts)
        } else {
            chrono::DateTime::from_timestamp(bucket_epoch, 0)
                .map(|dt| dt.with_timezone(&Local).format("%H:%M:%S").to_string())
                .unwrap_or(first_ts)
        };
        points.push(MetricPoint {
            ts: label,
            cpu_pct: cpu as f32,
            mem_pct: mem as f32,
            disk_read_bps: dr as u64,
            disk_write_bps: dw as u64,
            net_rx_bps: rx as u64,
            net_tx_bps: tx as u64,
        });
    }
    Ok(HistoryResponse {
        range: range.to_string(),
        bucket_secs,
        points,
        peak_cpu_pct: has_data.then_some(peak_cpu),
        peak_net_tx_bps: has_data.then_some(peak_tx),
    })
}

pub fn get_whitelist(conn: &Connection) -> AppResult<Vec<crate::types::WhitelistItem>> {
    let mut stmt = conn.prepare("SELECT id, kind, value, note, created_at FROM whitelist ORDER BY id DESC")?;
    let rows = stmt.query_map([], |r| {
        Ok(crate::types::WhitelistItem {
            id: r.get(0)?,
            kind: r.get(1)?,
            value: r.get(2)?,
            note: r.get(3)?,
            created_at: r.get(4)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>().map_err(Into::into)
}

pub fn add_whitelist(conn: &Connection, kind: &str, value: &str, note: Option<&str>) -> AppResult<()> {
    let allowed = ["process", "path", "ip", "port", "process_path"];
    if !allowed.contains(&kind) || value.trim().is_empty() {
        return Err(AppError::InvalidArg("白名单类型或值无效".into()));
    }
    conn.execute(
        "INSERT INTO whitelist (kind, value, note, created_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(kind, value) DO UPDATE SET note = excluded.note",
        params![kind, value.trim(), note, Utc::now().to_rfc3339()],
    )?;
    Ok(())
}

pub fn remove_whitelist(conn: &Connection, id: i64) -> AppResult<()> {
    conn.execute("DELETE FROM whitelist WHERE id = ?1", params![id])?;
    Ok(())
}

pub fn insert_connections(conn: &Connection, rows: &[crate::types::ConnectionItem]) -> AppResult<()> {
    let now = Utc::now();
    let ts = now.to_rfc3339();
    let epoch = now.timestamp();
    let tx = conn.unchecked_transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO connections
             (ts, ts_epoch, pid, process_name, process_path, local_addr, local_port,
              remote_addr, remote_port, protocol, state, geo_country, addr_kind,
              observed_duration_secs, bytes_sent, bytes_recv)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        )?;
        for c in rows {
            stmt.execute(params![
                ts,
                epoch,
                c.pid as i64,
                c.process_name,
                c.process_path,
                c.local_addr,
                c.local_port as i64,
                c.remote_addr,
                c.remote_port as i64,
                c.protocol,
                c.state,
                c.geo_country,
                format!("{:?}", c.addr_kind).to_lowercase(),
                c.observed_duration_secs.map(|v| v as i64),
                c.bytes_sent.map(|v| v as i64),
                c.bytes_recv.map(|v| v as i64),
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub fn query_connections(conn: &Connection, range: &str, limit: usize) -> AppResult<Vec<crate::types::ConnectionItem>> {
    let window = match range {
        "current" => 30,
        "1h" => 3600,
        "24h" => 86400,
        "7d" => 604800,
        _ => return Err(AppError::InvalidArg("range 仅支持 current / 1h / 24h / 7d".into())),
    };
    let cutoff = Utc::now().timestamp() - window;
    let mut stmt = conn.prepare(
        "SELECT pid, process_name, process_path, local_addr, local_port, remote_addr, remote_port,
                protocol, state, geo_country, addr_kind, observed_duration_secs, bytes_sent, bytes_recv
         FROM connections WHERE ts_epoch >= ?1 ORDER BY ts_epoch DESC, id DESC LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![cutoff, limit as i64], |r| {
        let kind: String = r.get(10)?;
        let addr_kind = match kind.as_str() {
            "loopback" => crate::types::AddrKind::Loopback,
            "private" => crate::types::AddrKind::Private,
            "linklocal" => crate::types::AddrKind::LinkLocal,
            "carriergradenat" => crate::types::AddrKind::CarrierGradeNat,
            "unspecified" => crate::types::AddrKind::Unspecified,
            "multicast" => crate::types::AddrKind::Multicast,
            _ => crate::types::AddrKind::Public,
        };
        Ok(crate::types::ConnectionItem {
            pid: r.get::<_, i64>(0)? as u32,
            process_name: r.get(1)?,
            process_path: r.get(2)?,
            signed: None,
            signer: None,
            local_addr: r.get(3)?,
            local_port: r.get::<_, i64>(4)? as u16,
            remote_addr: r.get(5)?,
            remote_port: r.get::<_, i64>(6)? as u16,
            protocol: r.get(7)?,
            state: r.get(8)?,
            addr_kind,
            geo_country: r.get(9)?,
            observed_duration_secs: r.get::<_, Option<i64>>(11)?.map(|v| v as u64),
            bytes_sent: None,
            bytes_recv: None,
            whitelisted: false,
            risk: crate::types::RiskLevel::Normal,
            confidence: crate::types::Confidence::Low,
            evidence: "历史审计记录".into(),
            advice: "如需进程签名或白名单状态请查看实时数据".into(),
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>().map_err(Into::into)
}

pub fn get_alerts(conn: &Connection, limit: usize) -> AppResult<Vec<crate::types::AlertItem>> {
    let mut stmt = conn.prepare(
        "SELECT id, ts, ts_epoch, rule_id, level, confidence, title, evidence, advice, source, acknowledged
         FROM alerts ORDER BY ts_epoch DESC, id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit as i64], |r| {
        let level: String = r.get(4)?;
        let confidence: String = r.get(5)?;
        Ok(crate::types::AlertItem {
            id: r.get(0)?,
            ts: r.get(1)?,
            ts_epoch: r.get(2)?,
            rule_id: r.get(3)?,
            level: match level.as_str() {
                "danger" => crate::types::RiskLevel::Danger,
                "warning" => crate::types::RiskLevel::Warning,
                _ => crate::types::RiskLevel::Normal,
            },
            confidence: match confidence.as_str() {
                "high" => crate::types::Confidence::High,
                "low" => crate::types::Confidence::Low,
                _ => crate::types::Confidence::Medium,
            },
            title: r.get(6)?,
            evidence: r.get(7)?,
            advice: r.get(8)?,
            source: r.get(9)?,
            acknowledged: r.get::<_, i64>(10)? != 0,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>().map_err(Into::into)
}

/// 带去重冷却窗口写入告警：同一 rule_id 在 cooldown_secs 内只写一次。返回是否写入。
pub fn insert_alert_if_cooled(
    conn: &Connection,
    rule_id: &str,
    level: crate::types::RiskLevel,
    confidence: crate::types::Confidence,
    title: impl AsRef<str>,
    evidence: impl AsRef<str>,
    advice: impl AsRef<str>,
    source: &str,
    cooldown_secs: i64,
) -> AppResult<bool> {
    let now = Utc::now();
    let epoch = now.timestamp();
    let rule_state: Option<(i64, i64)> = conn
        .query_row(
            "SELECT enabled, cooldown_secs FROM alert_rules WHERE id = ?1",
            params![rule_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((0, _)) = rule_state {
        return Ok(false); // 规则已停用：不写告警
    }
    let effective_cooldown = rule_state.map(|(_, s)| s).unwrap_or(cooldown_secs);
    let last: Option<i64> = conn
        .query_row(
            "SELECT MAX(ts_epoch) FROM alerts WHERE rule_id = ?1",
            params![rule_id],
            |r| r.get(0),
        )?;
    if let Some(last_ts) = last {
        if epoch - last_ts < effective_cooldown {
            return Ok(false);
        }
    }
    let level_s = serde_json::to_value(level)?.as_str().unwrap_or("warning").to_string();
    let conf_s = serde_json::to_value(confidence)?.as_str().unwrap_or("medium").to_string();
    conn.execute(
        "INSERT INTO alerts (ts, ts_epoch, rule_id, level, confidence, title, evidence, advice, source)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![now.to_rfc3339(), epoch, rule_id, level_s, conf_s, title.as_ref(), evidence.as_ref(), advice.as_ref(), source],
    )?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_config_is_valid() {
        assert_eq!(history_config("1h").unwrap(), (2, 3600));
        assert_eq!(history_config("24h").unwrap(), (60, 86400));
        assert_eq!(history_config("7d").unwrap(), (300, 604800));
        assert!(history_config("30d").is_err());
    }

    #[test]
    fn history_bucketing_and_retention() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        let now = Utc::now().timestamp();
        for i in 0..10 {
            conn.execute(
                "INSERT INTO metric_samples (ts, ts_epoch, cpu_pct, mem_pct, disk_read_bps, disk_write_bps, net_rx_bps, net_tx_bps)
                 VALUES ('t', ?1, ?2, 50.0, 0, 0, 0, 100)",
                params![now - i * 3, (i * 10) as f64],
            ).unwrap();
        }
        conn.execute(
            "INSERT INTO metric_samples (ts, ts_epoch, cpu_pct, mem_pct, disk_read_bps, disk_write_bps, net_rx_bps, net_tx_bps)
             VALUES ('old', ?1, 99.0, 99.0, 0, 0, 0, 0)",
            params![now - 40 * 86400],
        ).unwrap();
        assert_eq!(purge_older_than(&conn, 30).unwrap(), 1);
        let h = query_history(&conn, "1h").unwrap();
        assert_eq!(h.bucket_secs, 2);
        assert!(!h.points.is_empty());
        assert!(h.peak_cpu_pct.unwrap() >= 90.0);
        assert_eq!(h.peak_net_tx_bps, Some(100));
    }
}
