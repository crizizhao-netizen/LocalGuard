use std::{path::Path, sync::Arc};

use chrono::Utc;
use tauri::State;

use crate::{
    db,
    error::{AppError, AppResult},
    guard,
    maintenance::{backup, cleanup, integrity, privacy, report, smart},
    state::AppState,
    types::{
        BackupArchive, BackupRestoreResult, BackupVerifyResult, CleanupPreview, CleanupResult,
        ConfirmToken, ExportResponse, FileScanResult, HashResult, MaintenanceCounts, SmartStatus,
    },
};

#[tauri::command]
pub fn get_cleanup_preview(state: State<'_, Arc<AppState>>) -> AppResult<CleanupPreview> {
    Ok(cleanup::preview(&state.data_dir))
}

#[tauri::command]
pub fn request_cleanup_token(paths: Vec<String>) -> AppResult<ConfirmToken> {
    let digest = cleanup::selection_digest(&paths);
    let (impact, rollback) = guard::impact_and_rollback("cleanup_files", &format!("{} 个文件 ({digest})", paths.len()));
    crate::TOKEN_STORE.issue("cleanup_files", &digest, &impact, &rollback)
}

#[tauri::command]
pub fn execute_cleanup(
    state: State<'_, Arc<AppState>>,
    paths: Vec<String>,
    token: String,
) -> AppResult<CleanupResult> {
    let digest = cleanup::selection_digest(&paths);
    crate::TOKEN_STORE.verify(&token, "cleanup_files", &digest)?;
    let res = cleanup::execute_cleanup(&state.data_dir, &paths)?;
    {
        let conn = state.db.lock();
        guard::audit(&conn, "cleanup_files", &format!("{} 个文件", paths.len()), &result_status(&res), Some(&res.audit_detail))?;
        db::insert_maintenance_record(&conn, "cleanup_files", &format!("{} 个文件", res.removed_files), res.freed_bytes, Some(&res.audit_detail))?;
    }
    Ok(res)
}

fn result_status(res: &CleanupResult) -> &'static str {
    if res.removed_files == 0 { "failed" } else if res.skipped.is_empty() { "success" } else { "partial" }
}

#[tauri::command]
pub fn list_backups(state: State<'_, Arc<AppState>>) -> AppResult<Vec<BackupArchive>> {
    backup::list_backups(&state.data_dir)
}

#[tauri::command]
pub fn create_backup(state: State<'_, Arc<AppState>>, extra_dirs: Vec<String>) -> AppResult<BackupArchive> {
    let archive = backup::create_backup(&state.data_dir, &extra_dirs)?;
    let conn = state.db.lock();
    guard::audit(&conn, "create_backup", &archive.filename, "success", Some(&format!("entries={}, sha256={}", archive.entries, archive.sha256)))?;
    db::insert_maintenance_record(&conn, "create_backup", &archive.filename, archive.size_bytes, Some(&format!("{} 个条目，SHA-256={}", archive.entries, archive.sha256)))?;
    Ok(archive)
}

#[tauri::command]
pub fn verify_backup(_state: State<'_, Arc<AppState>>, path: String) -> AppResult<BackupVerifyResult> {
    backup::verify_backup(Path::new(&path))
}

#[tauri::command]
pub fn request_restore_token(state: State<'_, Arc<AppState>>, path: String) -> AppResult<ConfirmToken> {
    let allowed = std::fs::canonicalize(backup::backup_dir(&state.data_dir))?;
    let target = std::fs::canonicalize(&path)
        .map_err(|_| AppError::InvalidArg("备份文件不存在".into()))?;
    if !target.starts_with(&allowed) {
        return Err(AppError::InvalidArg("仅允许恢复本软件 backups 目录内的备份".into()));
    }
    let (impact, rollback) = guard::impact_and_rollback("restore_backup", &target.to_string_lossy());
    crate::TOKEN_STORE.issue("restore_backup", &target.to_string_lossy(), &impact, &rollback)
}

#[tauri::command]
pub fn restore_backup(
    state: State<'_, Arc<AppState>>,
    path: String,
    token: String,
) -> AppResult<BackupRestoreResult> {
    crate::TOKEN_STORE.verify(&token, "restore_backup", &path)?;
    let res = backup::restore_backup(&state.data_dir, Path::new(&path))?;
    let conn = state.db.lock();
    guard::audit(&conn, "restore_backup", &path, "success", Some(&res.message))?;
    db::insert_maintenance_record(&conn, "restore_backup", &path, 0, Some(&res.message))?;
    Ok(res)
}

#[tauri::command]
pub fn hash_file(path: String, expected: Option<String>) -> AppResult<HashResult> {
    integrity::hash_file(Path::new(&path), expected.as_deref())
}

#[tauri::command]
pub fn scan_files(root: String, min_large_mb: Option<u64>) -> AppResult<FileScanResult> {
    let min_bytes = min_large_mb.unwrap_or(100).clamp(1, 10_000) * 1024 * 1024;
    integrity::scan_directory(Path::new(&root), min_bytes)
}

#[tauri::command]
pub fn get_smart_status() -> AppResult<SmartStatus> {
    Ok(smart::probe())
}

#[tauri::command]
pub fn get_maintenance_counts(state: State<'_, Arc<AppState>>) -> AppResult<MaintenanceCounts> {
    db::maintenance_counts(&state.db.lock())
}

#[tauri::command]
pub fn purge_old_data(state: State<'_, Arc<AppState>>, days: u64) -> AppResult<u64> {
    let removed = privacy::purge_old(&state.db.lock(), days)?;
    Ok(removed)
}

#[tauri::command]
pub fn request_clear_history_token() -> AppResult<ConfirmToken> {
    let (impact, rollback) = guard::impact_and_rollback("clear_all_history", "localguard.db");
    crate::TOKEN_STORE.issue("clear_all_history", "localguard.db", &impact, &rollback)
}

#[tauri::command]
pub fn clear_all_history(state: State<'_, Arc<AppState>>, token: String) -> AppResult<()> {
    crate::TOKEN_STORE.verify(&token, "clear_all_history", "localguard.db")?;
    privacy::clear_all_history(&state.db.lock())
}

#[tauri::command]
pub fn request_secure_delete_token(state: State<'_, Arc<AppState>>, path: String) -> AppResult<ConfirmToken> {
    let canonical = privacy::validate_secure_delete_target(Path::new(&path), &state.data_dir)?;
    let target = canonical.to_string_lossy().to_string();
    let (impact, rollback) = guard::impact_and_rollback("secure_delete", &target);
    crate::TOKEN_STORE.issue("secure_delete", &target, &impact, &rollback)
}

#[tauri::command]
pub fn secure_delete_file(state: State<'_, Arc<AppState>>, path: String, token: String) -> AppResult<String> {
    let canonical = privacy::validate_secure_delete_target(Path::new(&path), &state.data_dir)?;
    let target = canonical.to_string_lossy().to_string();
    crate::TOKEN_STORE.verify(&token, "secure_delete", &target)?;
    let msg = privacy::secure_delete(&canonical, &state.data_dir)?;
    let conn = state.db.lock();
    guard::audit(&conn, "secure_delete", &target, "success", Some(&msg))?;
    db::insert_maintenance_record(&conn, "secure_delete", &target, 0, Some(&msg))?;
    Ok(msg)
}

#[tauri::command]
pub fn export_full_report(state: State<'_, Arc<AppState>>, format: String) -> AppResult<ExportResponse> {
    let conn = state.db.lock();
    let sys = crate::commands::system_info(&state)?;
    let resources = state.collector.sample_resources();
    let history = db::query_history(&conn, "1h")?;
    let processes = state.collector.sample_processes();
    let alerts = db::get_alerts(&conn, 200)?;
    let health = crate::engine::compute_health(&sys, &resources, &processes, &history.points, &alerts);
    let connections = db::query_connections(&conn, "24h", 200)?;
    let mut stmt = conn.prepare("SELECT ts, action, target, bytes_affected, detail FROM maintenance_records ORDER BY id DESC LIMIT 100")?;
    let maintenance = stmt.query_map([], |r| {
        Ok(report::MaintenanceRow {
            ts: r.get(0)?, action: r.get(1)?, target: r.get(2)?,
            bytes_affected: r.get::<_, i64>(3)? as u64, detail: r.get(4)?,
        })
    })?.collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);
    let payload = report::ReportPayload {
        generated_at: Utc::now().to_rfc3339(),
        system: sys,
        resources,
        health,
        connections,
        alerts,
        maintenance,
    };
    let res = report::build_report(&payload, &format)?;
    guard::audit(&conn, "export_full_report", &res.filename, "success", Some(&format!("format={format}, rows={}", res.rows)))?;
    Ok(res)
}
