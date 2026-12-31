use std::{sync::Arc, time::Duration};

use tauri::{
    image::Image,
    menu::{MenuBuilder, MenuEvent, MenuItemBuilder},
    tray::{TrayIconBuilder, TrayIconEvent},
    App, AppHandle, Manager,
};

use crate::{error::AppResult, state::AppState};

const TRAY_ID: &str = "localguard-tray";

fn format_rate(bps: u64) -> String {
    if bps >= 1024 * 1024 {
        format!("{:.1} MB", bps as f64 / (1024.0 * 1024.0))
    } else if bps >= 1024 {
        format!("{:.1} KB", bps as f64 / 1024.0)
    } else {
        format!("{bps} B")
    }
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn build_menu(app: &AppHandle, status_text: &str, paused: bool) -> AppResult<tauri::menu::Menu<tauri::Wry>> {
    let toggle_text = if paused { "恢复采样" } else { "暂停采样" };
    let status_item = MenuItemBuilder::with_id("tray_status", status_text)
        .enabled(false)
        .build(app)?;
    let menu = MenuBuilder::new(app)
        .item(&status_item)
        .separator()
        .text("tray_open", "打开主窗口")
        .text("tray_toggle", toggle_text)
        .separator()
        .text("tray_quit", "退出 LocalGuard")
        .build()?;
    Ok(menu)
}

fn status_summary(state: &AppState) -> String {
    let paused = state.sampling_paused.load(std::sync::atomic::Ordering::Relaxed);
    if paused {
        return "采样已暂停".into();
    }
    let Some(res) = state.last_resources.lock().as_ref().cloned() else {
        return "LocalGuard · 采集中…".into();
    };
    let mem_pct = if res.memory.total_bytes > 0 {
        res.memory.used_bytes as f64 / res.memory.total_bytes as f64 * 100.0
    } else {
        0.0
    };
    format!(
        "CPU {:.1}% | 内存 {:.1}% | ↓{}/s ↑{}/s",
        res.cpu.total_pct,
        mem_pct,
        format_rate(res.network.rx_bytes_per_sec),
        format_rate(res.network.tx_bytes_per_sec),
    )
}

pub fn setup(app: &App) -> AppResult<()> {
    let handle = app.handle();
    let state = app.state::<Arc<AppState>>();
    let menu = build_menu(&handle, &status_summary(&state), false)?;
    let icon = Image::from_bytes(include_bytes!("../icons/32x32.png"))?;
    let _tray = TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon)
        .tooltip("LocalGuard · 本地系统安全监测")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: tauri::tray::MouseButton::Left, .. } = event {
                show_main_window(&tray.app_handle());
            }
        })
        .on_menu_event(|app, event: MenuEvent| match event.id().as_ref() {
            "tray_open" => show_main_window(app),
            "tray_quit" => app.exit(0),
            "tray_toggle" => {
                let state = app.state::<Arc<AppState>>();
                let paused = !state.sampling_paused.load(std::sync::atomic::Ordering::Relaxed);
                state.sampling_paused.store(paused, std::sync::atomic::Ordering::Relaxed);
                if let Some(tray) = app.tray_by_id(TRAY_ID) {
                    let summary = status_summary(&state);
                    if let Ok(menu) = build_menu(app, &summary, paused) {
                        let _ = tray.set_menu(Some(menu));
                        let _ = tray.set_tooltip(Some(format!("LocalGuard · {summary}")));
                    }
                }
            }
            _ => {}
        })
        .build(app)?;
    start_status_updater(handle.clone());
    Ok(())
}

fn start_status_updater(app: AppHandle) {
    std::thread::Builder::new()
        .name("localguard-tray-updater".into())
        .spawn(move || loop {
            std::thread::sleep(Duration::from_secs(5));
            let Some(tray) = app.tray_by_id(TRAY_ID) else { break };
            let state = app.state::<Arc<AppState>>();
            let summary = status_summary(&state);
            let paused = state.sampling_paused.load(std::sync::atomic::Ordering::Relaxed);
            let _ = tray.set_tooltip(Some(format!("LocalGuard · {summary}")));
            if let Ok(menu) = build_menu(&app, &summary, paused) {
                let _ = tray.set_menu(Some(menu));
            }
        })
        .ok();
}
