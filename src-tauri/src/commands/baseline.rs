use std::sync::Arc;

use tauri::State;

use crate::{
    engine::baseline,
    error::AppResult,
    guard,
    state::AppState,
    types::{BaselineDiff, BaselineEntry, ConfirmToken, SignatureResult, SignatureTarget, StartupSnapshot},
};

#[tauri::command]
pub fn get_startup_snapshot() -> AppResult<StartupSnapshot> {
    Ok(baseline::collect_startup_snapshot())
}

#[tauri::command]
pub fn verify_startup_signatures(targets: Vec<SignatureTarget>) -> AppResult<Vec<SignatureResult>> {
    if targets.len() > 100 {
        return Err(crate::error::AppError::InvalidArg("单次签名校验目标不超过 100 项".into()));
    }
    Ok(baseline::verify_signature_targets(&targets))
}

#[tauri::command]
pub fn request_startup_toggle_token(id: String, enable: bool) -> AppResult<ConfirmToken> {
    let action = if enable { "enable_startup" } else { "disable_startup" };
    let (impact, rollback) = guard::impact_and_rollback(action, &id);
    crate::TOKEN_STORE.issue(action, &id, &impact, &rollback)
}

#[tauri::command]
pub fn toggle_startup_item(
    state: State<'_, Arc<AppState>>,
    id: String,
    enable: bool,
    token: String,
) -> AppResult<String> {
    baseline::toggle_startup(&state.db.lock(), &id, enable, &token)
}

#[tauri::command]
pub fn list_baselines(state: State<'_, Arc<AppState>>) -> AppResult<Vec<BaselineEntry>> {
    baseline::list_baselines(&state.db.lock())
}

#[tauri::command]
pub fn save_baseline(state: State<'_, Arc<AppState>>, label: String) -> AppResult<BaselineEntry> {
    baseline::save_baseline(&state.db.lock(), &label)
}

#[tauri::command]
pub fn compare_baseline(state: State<'_, Arc<AppState>>, id: i64) -> AppResult<BaselineDiff> {
    baseline::compare_baseline(&state.db.lock(), id)
}

#[tauri::command]
pub fn request_delete_baseline_token(id: i64) -> AppResult<ConfirmToken> {
    let target = id.to_string();
    let (impact, rollback) = guard::impact_and_rollback("delete_baseline", &target);
    crate::TOKEN_STORE.issue("delete_baseline", &target, &impact, &rollback)
}

#[tauri::command]
pub fn delete_baseline(
    state: State<'_, Arc<AppState>>,
    id: i64,
    token: String,
) -> AppResult<()> {
    baseline::delete_baseline(&state.db.lock(), id, &token)
}
