use std::sync::{atomic::Ordering, Arc};

use tauri::{AppHandle, State};

use crate::{
    error::AppResult,
    guard,
    state::AppState,
    types::{CapabilityInfo, SettingsInfo, TraySettingsInfo},
};

#[tauri::command]
pub fn get_tray_settings(state: State<'_, Arc<AppState>>) -> AppResult<TraySettingsInfo> {
    let bootstrap = state.bootstrap.lock().clone();
    #[cfg(windows)]
    let tray_capability = CapabilityInfo::full();
    #[cfg(not(windows))]
    let tray_capability = CapabilityInfo::unsupported("当前系统不支持创建系统托盘图标");
    Ok(TraySettingsInfo {
        close_to_tray: bootstrap.close_to_tray.unwrap_or(true),
        desktop_notifications: bootstrap.desktop_notifications.unwrap_or(true),
        sampling_paused: state.sampling_paused.load(Ordering::Relaxed),
        tray_capability,
    })
}

#[tauri::command]
pub fn set_tray_settings(
    state: State<'_, Arc<AppState>>,
    close_to_tray: bool,
    desktop_notifications: bool,
) -> AppResult<SettingsInfo> {
    {
        let mut bootstrap = state.bootstrap.lock();
        bootstrap.close_to_tray = Some(close_to_tray);
        bootstrap.desktop_notifications = Some(desktop_notifications);
        crate::config::save_bootstrap(&bootstrap)?;
    }
    let conn = state.db.lock();
    guard::audit(&conn, "update_tray_settings", "bootstrap.json", "success",
        Some(&format!("close_to_tray={close_to_tray}, desktop_notifications={desktop_notifications}")))?;
    drop(conn);
    super::get_settings(state)
}

#[tauri::command]
pub fn set_sampling_paused(state: State<'_, Arc<AppState>>, paused: bool) -> AppResult<bool> {
    state.sampling_paused.store(paused, Ordering::Relaxed);
    Ok(paused)
}

#[tauri::command]
pub fn show_main_window(app: AppHandle) -> AppResult<()> {
    crate::tray::show_main_window(&app);
    Ok(())
}
