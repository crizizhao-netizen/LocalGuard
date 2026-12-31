use std::{sync::Arc, time::{Duration, Instant}};

use chrono::Utc;
use tauri::State;

use crate::{
    commands::{build_process_meta, cached_signatures, system_info},
    db,
    error::{AppError, AppResult},
    state::AppState,
    types::{ConnectionItem, ExportResponse, NetworkSnapshot, WhitelistItem},
};

fn collect_snapshot(state: &Arc<AppState>) -> AppResult<NetworkSnapshot> {
    let mut processes = state.collector.sample_processes();
    cached_signatures(state, &mut processes);
    let meta = build_process_meta(&processes, state);
    let whitelist = db::get_whitelist(&state.db.lock())?;
    let persist = {
        let mut last = state.last_connections_persist.lock();
        if last.elapsed() >= Duration::from_secs(10) {
            *last = Instant::now();
            true
        } else {
            false
        }
    };
    let conn = state.db.lock();
    let geoip = state.geoip.lock();
    let mut collector = state.network_collector.lock();
    collector.collect(&geoip, &whitelist, &meta, &conn, persist)
}

#[tauri::command]
pub fn get_network_snapshot(state: State<'_, Arc<AppState>>) -> AppResult<NetworkSnapshot> {
    let snapshot = collect_snapshot(&state)?;
    *state.last_network_snapshot.lock() = Some(snapshot.clone());
    Ok(snapshot)
}

#[tauri::command]
pub fn list_whitelist(state: State<'_, Arc<AppState>>) -> AppResult<Vec<WhitelistItem>> {
    db::get_whitelist(&state.db.lock())
}

#[tauri::command]
pub fn add_whitelist(
    state: State<'_, Arc<AppState>>,
    kind: String,
    value: String,
    note: Option<String>,
) -> AppResult<Vec<WhitelistItem>> {
    let sys = system_info(&state)?;
    db::add_whitelist(&state.db.lock(), &kind, &value, note.as_deref())?;
    db::insert_audit(
        &state.db.lock(),
        "whitelist_add",
        &format!("{kind}:{value}"),
        &sys.username,
        "success",
        note.as_deref(),
    )?;
    db::get_whitelist(&state.db.lock())
}

#[tauri::command]
pub fn remove_whitelist(state: State<'_, Arc<AppState>>, id: i64) -> AppResult<Vec<WhitelistItem>> {
    let sys = system_info(&state)?;
    let label = state.db.lock().query_row("SELECT kind || ':' || value FROM whitelist WHERE id = ?1", [id], |r| r.get::<_, String>(0)).unwrap_or_else(|_| id.to_string());
    db::remove_whitelist(&state.db.lock(), id)?;
    db::insert_audit(&state.db.lock(), "whitelist_remove", &label, &sys.username, "success", None)?;
    db::get_whitelist(&state.db.lock())
}

fn csv_cell(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn to_csv(items: &[ConnectionItem]) -> String {
    let mut out = String::from("采集时间,PID,进程名,进程路径,签名状态,本地地址,本地端口,远程地址,远程端口,协议,状态,IP归属,离线地理归属,观测时长秒,风险等级,置信度,检测依据,建议操作\n");
    for c in items {
        let row = [
            Utc::now().to_rfc3339(),
            c.pid.to_string(),
            c.process_name.clone(),
            c.process_path.clone().unwrap_or_default(),
            match c.signed { Some(true) => "已签名".into(), Some(false) => "无有效签名".into(), None => "未校验/受限".into() },
            c.local_addr.clone(),
            c.local_port.to_string(),
            c.remote_addr.clone(),
            c.remote_port.to_string(),
            c.protocol.clone(),
            c.state.clone(),
            format!("{:?}", c.addr_kind).to_lowercase(),
            c.geo_country.clone().unwrap_or_default(),
            c.observed_duration_secs.map(|v| v.to_string()).unwrap_or_default(),
            format!("{:?}", c.risk).to_lowercase(),
            format!("{:?}", c.confidence).to_lowercase(),
            c.evidence.clone(),
            c.advice.clone(),
        ];
        out.push_str(&row.iter().map(|s| csv_cell(s)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

#[tauri::command]
pub fn export_connections(
    state: State<'_, Arc<AppState>>,
    range: String,
    format: String,
) -> AppResult<ExportResponse> {
    let items = if range == "current" {
        state.last_network_snapshot.lock()
            .clone()
            .map(|s| s.connections)
            .unwrap_or_else(|| collect_snapshot(&state).map(|s| s.connections).unwrap_or_default())
    } else {
        db::query_connections(&state.db.lock(), &range, 2000)?
    };
    let fmt = format.to_lowercase();
    let content = match fmt.as_str() {
        "csv" => to_csv(&items),
        "json" => serde_json::to_string_pretty(&items)?,
        _ => return Err(AppError::InvalidArg("format 仅支持 csv / json".into())),
    };
    let sys = system_info(&state)?;
    db::insert_audit(&state.db.lock(), "export_connections", &format!("{range}.{fmt}"), &sys.username, "success", Some(&format!("{} 条", items.len())))?;
    Ok(ExportResponse {
        filename: format!("localguard-connections-{}-{}.{}", range, Utc::now().format("%Y%m%d-%H%M%S"), fmt),
        format: fmt,
        content,
        rows: items.len(),
    })
}

#[tauri::command]
pub fn get_alerts(state: State<'_, Arc<AppState>>, limit: Option<usize>) -> AppResult<crate::types::AlertsResponse> {
    let limit = limit.unwrap_or(200).clamp(1, 1000);
    let alerts = db::get_alerts(&state.db.lock(), limit)?;
    Ok(crate::types::AlertsResponse { total: alerts.len(), alerts })
}

