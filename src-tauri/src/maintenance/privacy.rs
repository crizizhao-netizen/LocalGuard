use std::{fs, io::{Seek, Write}, path::{Component, Path, PathBuf}};

use crate::{
    error::{AppError, AppResult},
    guard,
};

pub fn purge_old(conn: &rusqlite::Connection, days: u64) -> AppResult<u64> {
    let clamped = days.clamp(1, 3650);
    let removed = crate::db::purge_older_than(conn, clamped)?;
    guard::audit(conn, "purge_old_data", &format!("{clamped} 天"), "success", Some(&format!("removed={removed}")))?;
    crate::db::insert_maintenance_record(conn, "purge_old_data", &format!("保留 {clamped} 天"), removed, Some(&format!("清理 {removed} 条历史记录")))?;
    Ok(removed)
}

/// 一键清空本软件全部历史采集数据（保留配置/白名单/规则，并写入本次清空审计记录）。
pub fn clear_all_history(conn: &rusqlite::Connection) -> AppResult<()> {
    let tx = conn.unchecked_transaction()?;
    for table in ["metric_samples", "process_snapshots", "connections", "alerts", "maintenance_records", "audit_log"] {
        tx.execute(&format!("DELETE FROM {table}"), [])?;
    }
    tx.commit()?;
    guard::audit(conn, "clear_all_history", "localguard.db", "success", Some("已清空指标/进程/连接/告警/维护与旧审计记录；本条审计为清空后留存"))?;
    Ok(())
}

/// 严格校验单文件安全覆写删除目标：禁止系统关键目录、软件自身目录与运行文件、符号链接与目录。
pub fn validate_secure_delete_target(path: &Path, data_dir: &Path) -> AppResult<PathBuf> {
    let raw = path.to_string_lossy().to_string();
    if raw.trim().is_empty() {
        return Err(AppError::InvalidArg("文件路径不能为空".into()));
    }
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(AppError::InvalidArg("安全删除仅接受绝对路径，且不允许 .. / . 穿越段".into()));
    }
    if crate::config::is_system_critical(path) {
        return Err(AppError::InvalidArg("禁止安全删除系统关键目录下的文件".into()));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|_| AppError::InvalidArg("目标文件不存在或无法解析路径".into()))?;
    // Windows 下 current_exe() 与 canonicalize() 的 \\?\ 前缀可能不一致，统一归一化后比较
    let norm = |p: &Path| crate::config::normalized_lower(p);
    let canonical_s = norm(&canonical);
    let canonical_data = fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let data_s = norm(&canonical_data);
    if canonical_s == data_s || canonical_s.starts_with(&format!("{data_s}\\")) {
        return Err(AppError::InvalidArg("禁止安全删除 LocalGuard 数据目录内的文件（请使用隐私擦除功能）".into()));
    }
    if let Ok(exe) = std::env::current_exe() {
        let exe_canon = fs::canonicalize(&exe).unwrap_or(exe);
        if canonical_s == norm(&exe_canon) {
            return Err(AppError::InvalidArg("禁止安全删除 LocalGuard 运行文件".into()));
        }
        if let Some(exe_dir) = exe_canon.parent() {
            let exe_dir_s = norm(exe_dir);
            if !exe_dir_s.is_empty() && canonical_s.starts_with(&format!("{exe_dir_s}\\")) {
                return Err(AppError::InvalidArg("禁止安全删除 LocalGuard 运行文件".into()));
            }
        }
    }
    let meta = fs::symlink_metadata(&canonical)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AppError::InvalidArg("安全删除仅允许普通文件，不允许符号链接或目录".into()));
    }
    if meta.len() > 2 * 1024 * 1024 * 1024 {
        return Err(AppError::InvalidArg("单文件超过 2GB 上限，拒绝覆写删除".into()));
    }
    Ok(canonical)
}

/// 3 遍覆写（0x00 / 0xFF / 0xA5）后删除；受文件系统日志与 SSD 磨损均衡限制，不能保证物理不可恢复。
pub fn secure_delete(path: &Path, data_dir: &Path) -> AppResult<String> {
    let target = validate_secure_delete_target(path, data_dir)?;
    let size = fs::metadata(&target)?.len();
    {
        let mut file = fs::OpenOptions::new().write(true).open(&target)?;
        for pattern in [0x00u8, 0xFF, 0xA5] {
            let buf = vec![pattern; 64 * 1024];
            let mut remaining = size;
            file.seek(std::io::SeekFrom::Start(0))?;
            while remaining > 0 {
                let n = (remaining as usize).min(buf.len());
                file.write_all(&buf[..n])?;
                remaining -= n as u64;
            }
            file.sync_all()?;
        }
    }
    fs::remove_file(&target)?;
    Ok(format!(
        "已执行 3 遍覆写并删除 {}（{} 字节）；提示：受 SSD 磨损均衡与文件系统日志影响，不保证物理介质层面完全不可恢复",
        target.display(),
        size
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn clear_all_and_purge_old_work_on_real_schema() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("../db/schema.sql")).unwrap();
        let now = Utc::now().timestamp();
        conn.execute(
            "INSERT INTO metric_samples (ts, ts_epoch, cpu_pct, mem_pct, disk_read_bps, disk_write_bps, net_rx_bps, net_tx_bps)
             VALUES ('old', ?1, 10, 10, 0, 0, 0, 0)",
            [now - 40 * 86400],
        ).unwrap();
        conn.execute(
            "INSERT INTO metric_samples (ts, ts_epoch, cpu_pct, mem_pct, disk_read_bps, disk_write_bps, net_rx_bps, net_tx_bps)
             VALUES ('new', ?1, 10, 10, 0, 0, 0, 0)",
            [now],
        ).unwrap();
        assert_eq!(purge_old(&conn, 30).unwrap(), 1);
        clear_all_history(&conn).unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM metric_samples", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0);
        // 一键清空会清除旧审计记录，但必须保留本次清空审计作为唯一留痕
        let audits: i64 = conn.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0)).unwrap();
        assert_eq!(audits, 1, "一键清空后应保留本次清空审计记录");
        let detail: String = conn.query_row("SELECT detail FROM audit_log LIMIT 1", [], |r| r.get(0)).unwrap();
        assert!(detail.contains("清空后留存"));
    }

    #[test]
    fn rejects_system_and_self_paths_for_secure_delete() {
        let data = std::env::temp_dir().join("lg-secure-test-data");
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let sys_ini = PathBuf::from(sys).join("win.ini");
        assert!(validate_secure_delete_target(&sys_ini, &data).is_err());
        assert!(validate_secure_delete_target(&data.join("localguard.db"), &data).is_err());
        assert!(validate_secure_delete_target(Path::new("relative.txt"), &data).is_err());
        let exe = std::env::current_exe().unwrap();
        assert!(validate_secure_delete_target(&exe, &data).is_err());
    }

    #[test]
    fn secure_delete_overwrites_and_removes_file() {
        let dir = std::env::temp_dir().join(format!("lg-secure-delete-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let data = dir.join("data");
        fs::create_dir_all(&data).unwrap();
        let target = dir.join("secret.tmp");
        fs::write(&target, b"top secret data").unwrap();
        let res = secure_delete(&target, &data).unwrap();
        assert!(res.contains("3 遍覆写"));
        assert!(!target.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
