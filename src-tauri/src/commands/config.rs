use std::sync::Arc;

use tauri::State;

use crate::{
    commands::system_info,
    config::{self, DB_FILE},
    db,
    error::{AppError, AppResult},
    state::AppState,
    types::{DataDirChangeResult, GeoIpStatus, RulesReloadResult},
};

#[tauri::command]
pub fn set_data_dir(
    state: State<'_, Arc<AppState>>,
    path: String,
    migrate: bool,
) -> AppResult<DataDirChangeResult> {
    let sys = system_info(&state)?;
    let old_dir = state.data_dir.clone();
    let old_db = old_dir.join(DB_FILE);
    let old_size = config::db_size(&old_db);
    let required = old_size.saturating_mul(2);

    let validated = match config::validate_target_dir(&path, required) {
        Ok(p) => p,
        Err(e) => {
            let _ = db::insert_audit(&state.db.lock(), "data_dir_change", &path, &sys.username, "rejected", Some(&e.to_string()));
            return Err(e);
        }
    };
    let new_db = validated.join(DB_FILE);
    let mut did_migrate = false;
    let mut detail = String::new();

    if migrate && old_db.exists() {
        let bytes = config::migrate_database(&old_db, &new_db)?;
        did_migrate = true;
        detail = format!("已校验并迁移数据库 {} 字节（SHA-256 一致）", bytes);
    }

    let mut bootstrap = state.bootstrap.lock().clone();
    bootstrap.data_dir = Some(validated.to_string_lossy().to_string());
    config::save_bootstrap(&bootstrap)?;

    let audit_detail = format!(
        "{}{}；修改将在重启软件后生效，旧目录数据未删除",
        detail,
        if std::env::var("LOCALGUARD_DATA_DIR").map(|v| !v.trim().is_empty()).unwrap_or(false) {
            "；注意当前环境变量 LOCALGUARD_DATA_DIR 优先级更高，需移除后生效"
        } else { "" }
    );
    db::insert_audit(&state.db.lock(), "data_dir_change", &validated.to_string_lossy(), &sys.username, "success", Some(&audit_detail))?;
    if did_migrate && new_db.exists() && new_db != old_db {
        if let Ok(conn) = rusqlite::Connection::open(&new_db) {
            let _ = db::insert_audit(&conn, "data_dir_change", &validated.to_string_lossy(), &sys.username, "success", Some(&audit_detail));
        }
    }

    Ok(DataDirChangeResult {
        effective_data_dir: old_dir.to_string_lossy().to_string(),
        pending_data_dir: validated.to_string_lossy().to_string(),
        restart_required: true,
        migrated: did_migrate,
        message: format!("{audit_detail}。请重启 LocalGuard 后生效。"),
    })
}

#[tauri::command]
pub fn reset_data_dir(state: State<'_, Arc<AppState>>) -> AppResult<DataDirChangeResult> {
    let sys = system_info(&state)?;
    let mut bootstrap = state.bootstrap.lock().clone();
    bootstrap.data_dir = None;
    config::save_bootstrap(&bootstrap)?;
    let default_dir = config::default_data_dir();
    let detail = format!("已恢复默认目录 {}；重启软件后生效，旧目录数据未删除", default_dir.to_string_lossy());
    db::insert_audit(&state.db.lock(), "data_dir_reset", &default_dir.to_string_lossy(), &sys.username, "success", Some(&detail))?;
    Ok(DataDirChangeResult {
        effective_data_dir: state.data_dir.to_string_lossy().to_string(),
        pending_data_dir: default_dir.to_string_lossy().to_string(),
        restart_required: true,
        migrated: false,
        message: detail,
    })
}

#[tauri::command]
pub fn set_geoip_path(state: State<'_, Arc<AppState>>, path: Option<String>) -> AppResult<GeoIpStatus> {
    let sys = system_info(&state)?;
    let cleaned = path.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if let Some(ref p) = cleaned {
        let path_buf = std::path::PathBuf::from(p);
        if !path_buf.is_absolute() {
            return Err(AppError::InvalidArg("离线 GeoIP 路径必须是绝对路径".into()));
        }
        if !path_buf.is_file() {
            return Err(AppError::InvalidArg("离线 GeoIP 文件不存在".into()));
        }
        let ext = path_buf.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
        if ext != "mmdb" && ext != "json" {
            return Err(AppError::InvalidArg("仅支持本地 .mmdb 或 .json 离线归属库".into()));
        }
    }
    let geoip_db = crate::collector::network::GeoIpDb::load(cleaned.as_deref());
    let status = geoip_db.status();
    *state.geoip.lock() = geoip_db;
    let mut bootstrap = state.bootstrap.lock().clone();
    bootstrap.geoip_path = cleaned.clone();
    config::save_bootstrap(&bootstrap)?;
    db::insert_audit(
        &state.db.lock(),
        "geoip_config",
        cleaned.as_deref().unwrap_or("未配置"),
        &sys.username,
        "success",
        status.reason.as_deref(),
    )?;
    Ok(status)
}

#[tauri::command]
pub fn reload_remote_rules(state: State<'_, Arc<AppState>>) -> AppResult<RulesReloadResult> {
    let sys = system_info(&state)?;
    let set = crate::security::remote::RemoteRuleSet::load();
    let result = RulesReloadResult {
        rules_count: set.rules.len(),
        source: set.source.clone(),
        is_builtin: set.is_builtin,
    };
    db::insert_audit(
        &state.db.lock(),
        "remote_rules_reload",
        &result.source,
        &sys.username,
        if set.load_error.is_some() { "warning" } else { "success" },
        set.load_error.as_deref(),
    )?;
    *state.remote_rules.lock() = set;
    Ok(result)
}
