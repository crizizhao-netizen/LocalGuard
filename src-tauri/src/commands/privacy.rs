use std::sync::Arc;

use tauri::State;

use crate::{
    commands::{build_process_meta, cached_signatures, network::get_network_snapshot},
    db,
    error::AppResult,
    state::AppState,
    types::PrivacySnapshot,
};

#[tauri::command]
pub fn get_privacy_snapshot(state: State<'_, Arc<AppState>>) -> AppResult<PrivacySnapshot> {
    let mut processes = state.collector.sample_processes();
    cached_signatures(&state, &mut processes);
    let meta = build_process_meta(&processes, &state);
    let whitelist = db::get_whitelist(&state.db.lock())?;
    let connections = {
        let cached = state.last_network_snapshot.lock().clone();
        match cached {
            Some(s) => s.connections,
            None => get_network_snapshot(state.clone())?.connections,
        }
    };
    let rules = state.remote_rules.lock().clone();
    let geoip = state.geoip.lock();
    crate::security::collect_privacy(&state.db.lock(), &rules, &meta, &connections, &whitelist, &geoip)
}
