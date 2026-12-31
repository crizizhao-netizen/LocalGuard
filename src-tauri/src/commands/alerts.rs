use std::sync::Arc;

use tauri::State;

use crate::{
    db,
    error::AppResult,
    guard,
    state::AppState,
    types::{AlertRule, AlertRuleUpdate, AlertRuleUpdateResult, AlertsResponse, AuditLogResponse},
};

#[tauri::command]
pub fn list_alerts(
    state: State<'_, Arc<AppState>>,
    limit: Option<usize>,
    level: Option<String>,
    unread_only: Option<bool>,
) -> AppResult<AlertsResponse> {
    let alerts = db::get_alerts_filtered(
        &state.db.lock(),
        limit.unwrap_or(200).clamp(1, 1000),
        level.as_deref(),
        unread_only.unwrap_or(false),
    )?;
    let total = alerts.len();
    Ok(AlertsResponse { alerts, total })
}

#[tauri::command]
pub fn set_alerts_acknowledged(
    state: State<'_, Arc<AppState>>,
    ids: Vec<i64>,
    acknowledged: bool,
) -> AppResult<usize> {
    let conn = state.db.lock();
    let count = db::acknowledge_alerts(&conn, &ids, acknowledged)?;
    guard::audit(&conn, "acknowledge_alerts", &format!("{} 条", ids.len()), "success",
        Some(&format!("acknowledged={acknowledged}, affected={count}")))?;
    Ok(count)
}

#[tauri::command]
pub fn list_alert_rules(state: State<'_, Arc<AppState>>) -> AppResult<Vec<AlertRule>> {
    db::get_alert_rules(&state.db.lock())
}

#[tauri::command]
pub fn save_alert_rule(
    state: State<'_, Arc<AppState>>,
    rule: AlertRuleUpdate,
) -> AppResult<AlertRuleUpdateResult> {
    let conn = state.db.lock();
    let current = db::get_alert_rules(&conn)?
        .into_iter()
        .find(|r| r.id == rule.id)
        .ok_or_else(|| crate::error::AppError::InvalidArg("未知告警规则 ID".into()))?;
    let updated = AlertRule {
        id: current.id.clone(),
        name: current.name.clone(),
        enabled: rule.enabled.unwrap_or(current.enabled),
        threshold: rule.threshold.unwrap_or(current.threshold),
        duration_secs: rule.duration_secs.unwrap_or(current.duration_secs),
        cooldown_secs: rule.cooldown_secs.unwrap_or(current.cooldown_secs),
        level: rule.level.unwrap_or(current.level),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    db::update_alert_rule(&conn, &updated)?;
    guard::audit(&conn, "update_alert_rule", &updated.id, "success",
        Some(&format!("enabled={}, threshold={}, duration={}s, cooldown={}s, level={:?}",
            updated.enabled, updated.threshold, updated.duration_secs, updated.cooldown_secs, updated.level)))?;
    Ok(AlertRuleUpdateResult { rules: db::get_alert_rules(&conn)? })
}

#[tauri::command]
pub fn list_audit_logs(state: State<'_, Arc<AppState>>, limit: Option<usize>) -> AppResult<AuditLogResponse> {
    let items = db::get_audit_logs(&state.db.lock(), limit.unwrap_or(200).clamp(1, 1000))?;
    let total = items.len();
    Ok(AuditLogResponse { items, total })
}
