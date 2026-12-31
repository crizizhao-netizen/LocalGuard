pub mod alerts;
pub mod baseline;
pub mod config;
pub mod emergency;
pub mod maintenance;
pub mod network;
pub mod privacy;
pub mod tray;

use std::{collections::HashMap, sync::{Arc, atomic::Ordering}, time::{Duration, Instant}};

use chrono::Utc;
use tauri::State;

use crate::collector::network::ProcessMeta;

use crate::{
    db,
    engine::compute_health,
    error::{AppError, AppResult},
    state::AppState,
    types::{DashboardData, HistoryResponse, ProcessListResponse, ResourceSnapshot, SampleStatus, SignatureInfo, SystemInfo},
};

pub(crate) fn build_process_meta(
    processes: &[crate::types::ProcessInfo],
    state: &AppState,
) -> HashMap<u32, ProcessMeta> {
    let cache = state.signatures.lock();
    processes.iter().map(|p| {
        let (signed, signer) = match (&p.path, p.signed) {
            (Some(_path), Some(s)) => (Some(s), p.signer.clone()),
            (Some(path), None) => cache.get(path.as_str())
                .map(|i| (i.signed, i.signer.clone()))
                .unwrap_or((None, None)),
            _ => (p.signed, p.signer.clone()),
        };
        (p.pid, ProcessMeta { name: p.name.clone(), path: p.path.clone(), signed, signer })
    }).collect()
}

pub(crate) fn cached_signatures(state: &AppState, processes: &mut [crate::types::ProcessInfo]) {
    let cache = state.signatures.lock();
    for p in processes.iter_mut() {
        if let Some(path) = &p.path {
            if let Some(info) = cache.get(path.as_str()) {
                p.signed = info.signed;
                p.signer = info.signer.clone();
            }
        }
    }
}

pub(crate) fn system_info(state: &AppState) -> AppResult<SystemInfo> {
    let identity = {
        let cached = state.system_cache.lock();
        match &*cached {
            Some(id) => (*id).clone(),
            None => state.platform.identity()?,
        }
    };
    let security = {
        let cached = state.security_cache.lock();
        match &*cached {
            Some(s) => (*s).clone(),
            None => state.platform.security_status(),
        }
    };
    Ok(SystemInfo {
        os_name: identity.os_name,
        os_version: identity.os_version,
        os_build: identity.os_build,
        arch: identity.arch,
        hostname: identity.hostname,
        username: identity.username,
        uptime_secs: identity.uptime_secs,
        boot_time: identity.boot_time,
        is_admin: identity.is_admin,
        firewall_enabled: security.firewall_enabled,
        defender_enabled: security.defender_enabled,
        collected_at: Utc::now().to_rfc3339(),
    })
}

pub(crate) fn current_sample_status(state: &AppState) -> AppResult<SampleStatus> {
    let mut status = state.sample_status.lock().clone();
    status.interval_secs = state.interval_secs.load(Ordering::Relaxed);
    status.sample_count = db::sample_count(&state.db.lock())?;
    Ok(status)
}

#[tauri::command]
pub fn get_dashboard(state: State<'_, Arc<AppState>>) -> AppResult<DashboardData> {
    let sys = system_info(&state)?;
    let resources = state.collector.sample_resources();
    let history = db::query_history(&state.db.lock(), "1h")?;
    let mut processes = state.collector.sample_processes();
    cached_signatures(&state, &mut processes);
    let alerts = db::get_alerts(&state.db.lock(), 100)?;
    let health = compute_health(&sys, &resources, &processes, &history.points, &alerts);
    let mut top_processes = processes.into_iter().take(5).collect::<Vec<_>>();
    for p in top_processes.iter_mut() {
        if p.signed.is_none() {
            if let Some(path) = &p.path {
                let cached = state.signatures.lock().get(path).cloned();
                if let Some(info) = cached {
                    p.signed = info.signed;
                    p.signer = info.signer;
                }
            }
        }
    }
    Ok(DashboardData {
        system: sys,
        resources,
        health,
        top_processes,
        sample_status: current_sample_status(&state)?,
    })
}

#[tauri::command]
pub fn get_resources(state: State<'_, Arc<AppState>>) -> AppResult<ResourceSnapshot> {
    Ok(state.collector.sample_resources())
}

#[tauri::command]
pub fn get_processes(state: State<'_, Arc<AppState>>) -> AppResult<ProcessListResponse> {
    let mut processes = state.collector.sample_processes();
    cached_signatures(&state, &mut processes);
    let collected_at = Utc::now().to_rfc3339();

    let mut last = state.last_process_persist.lock();
    if last.elapsed() >= Duration::from_secs(10) {
        db::insert_process_batch(&state.db.lock(), &processes)?;
        *last = Instant::now();
    }
    Ok(ProcessListResponse { total: processes.len(), processes, collected_at })
}

#[tauri::command]
pub fn get_history(state: State<'_, Arc<AppState>>, range: String) -> AppResult<HistoryResponse> {
    db::query_history(&state.db.lock(), &range)
}

#[tauri::command]
pub fn get_sample_status(state: State<'_, Arc<AppState>>) -> AppResult<SampleStatus> {
    current_sample_status(&state)
}

#[tauri::command]
pub fn set_sample_interval(state: State<'_, Arc<AppState>>, secs: u64) -> AppResult<SampleStatus> {
    let clamped = secs.clamp(1, 60);
    state.interval_secs.store(clamped, Ordering::Relaxed);
    {
        let mut status = state.sample_status.lock();
        status.interval_secs = clamped;
    }
    let value = clamped.to_string();
    state.db.lock().execute(
        "INSERT INTO app_settings (key, value_json) VALUES ('interval_secs', ?1)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
        [&value],
    )?;
    current_sample_status(&state)
}

#[tauri::command]
pub fn get_settings(state: State<'_, Arc<AppState>>) -> AppResult<crate::types::SettingsInfo> {
    let retention = state
        .db
        .lock()
        .query_row("SELECT value_json FROM app_settings WHERE key = 'retention_days'", [], |r| r.get::<_, String>(0))
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(crate::state::DEFAULT_RETENTION_DAYS);
    let bootstrap = state.bootstrap.lock().clone();
    let rules = state.remote_rules.lock();
    Ok(crate::types::SettingsInfo {
        data_dir: state.data_dir.to_string_lossy().to_string(),
        effective_data_dir: state.data_dir.to_string_lossy().to_string(),
        bootstrap_data_dir: bootstrap.data_dir.clone(),
        env_override: std::env::var("LOCALGUARD_DATA_DIR").map(|v| !v.trim().is_empty()).unwrap_or(false),
        db_size_bytes: crate::config::db_size(&state.data_dir.join(crate::config::DB_FILE)),
        geoip_path: bootstrap.geoip_path.clone(),
        remote_rules_path: rules.source.clone(),
        interval_secs: state.interval_secs.load(Ordering::Relaxed),
        retention_days: retention,
        is_admin: system_info(&state)?.is_admin,
        close_to_tray: bootstrap.close_to_tray.unwrap_or(true),
        desktop_notifications: bootstrap.desktop_notifications.unwrap_or(true),
    })
}

#[tauri::command]
pub fn set_retention_days(state: State<'_, Arc<AppState>>, days: u64) -> AppResult<crate::types::SettingsInfo> {
    let clamped = days.clamp(1, 3650);
    let value = clamped.to_string();
    {
        let conn = state.db.lock();
        conn.execute(
            "INSERT INTO app_settings (key, value_json) VALUES ('retention_days', ?1)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            [&value],
        )?;
        db::purge_older_than(&conn, clamped)?;
    }
    get_settings(state)
}

#[tauri::command]
pub fn request_elevate(state: State<'_, Arc<AppState>>) -> AppResult<String> {
    state.platform.elevate()
}

#[tauri::command]
pub fn verify_process_signature(state: State<'_, Arc<AppState>>, path: String) -> AppResult<SignatureInfo> {
    if path.is_empty() {
        return Err(AppError::InvalidArg("进程路径为空，无法校验数字签名".into()));
    }
    if let Some(info) = state.signatures.lock().get(&path).cloned() {
        return Ok(info);
    }
    let info = state.platform.verify_signature(&path).unwrap_or(SignatureInfo {
        signed: None,
        signer: None,
        method: "无法读取签名（需要管理员权限或文件已不存在）".into(),
    });
    state.signatures.lock().insert(path, info.clone());
    Ok(info)
}
