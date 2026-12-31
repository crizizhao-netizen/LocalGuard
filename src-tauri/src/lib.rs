pub mod collector;
mod commands;
pub mod config;
pub mod db;
pub mod engine;
pub mod error;
pub mod guard;
pub mod maintenance;
pub mod platform;
pub mod security;
mod state;
mod tray;
pub mod types;

/// 高危操作确认令牌全局存储（进程内一次性、180 秒有效）。
pub static TOKEN_STORE: once_cell::sync::Lazy<guard::TokenStore> =
    once_cell::sync::Lazy::new(guard::TokenStore::default);

use std::{sync::{atomic::Ordering, Arc}, time::Duration};

use crate::state::AppState;

fn spawn_background_sampler(state: Arc<AppState>) {
    let spawned = std::thread::Builder::new()
        .name("localguard-sampler".into())
        .spawn(move || {
            loop {
                let tick = std::time::Instant::now();
                if !state.sampling_paused.load(Ordering::Relaxed) {
                    let snapshot = state.collector.sample_resources();
                    *state.last_resources.lock() = Some(snapshot.clone());
                    let result = {
                        let conn = state.db.lock();
                        db::insert_sample(&conn, &snapshot)
                    };
                    {
                        let mut status = state.sample_status.lock();
                        status.last_sample_at = Some(snapshot.collected_at.clone());
                        status.collector_error = match result {
                            Ok(()) => None,
                            Err(e) => Some(e.to_string()),
                        };
                    }
                }
                let interval = state.interval_secs.load(Ordering::Relaxed).max(1);
                while tick.elapsed() < Duration::from_secs(interval) {
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        });
        if let Err(e) = spawned {
            eprintln!("[LocalGuard] 启动后台采样线程失败，界面仍可用但无实时指标: {e}");
        }
}

#[cfg(test)]
mod live_tests {
    use crate::{collector::Collector, platform};

    #[test]
    fn collector_reads_real_system_state() {
        let collector = Collector::new();
        std::thread::sleep(std::time::Duration::from_millis(250));
        let first = collector.sample_resources();
        std::thread::sleep(std::time::Duration::from_millis(250));
        let second = collector.sample_resources();
        assert!(!first.cpu.core_pcts.is_empty(), "应读取到真实 CPU 核心列表");
        assert!(second.memory.total_bytes > 0, "应读取到真实物理内存");
        assert!(second.disk.total_bytes > 0, "应读取到真实磁盘容量");
        assert!(second.network.total_rx_bytes > 0 || second.network.total_tx_bytes > 0, "应读取到真实网卡累计流量");
        assert!(second.cpu.temperature_c.reason.is_some(), "无法读取的温度必须给出原因而非模拟值");
        assert!(second.gpu.reason.is_some(), "未启用的 GPU 读数必须给出原因");

        let procs = collector.sample_processes();
        assert!(procs.len() > 5, "应枚举到真实进程列表");
        assert!(procs.iter().any(|p| p.pid > 0 && !p.name.is_empty()));
        assert!(procs.iter().all(|p| p.signed.is_none()), "未校验签名前不得伪造签名状态");

        let identity = platform::current().identity().unwrap();
        assert!(!identity.os_name.is_empty());
        assert!(identity.uptime_secs > 0, "应读取到真实开机时长");
        println!(
            "真实系统: {} {} ({}) | 用户 {} | 管理员 {}",
            identity.os_name, identity.os_version, identity.os_build, identity.username, identity.is_admin
        );
        println!("真实 CPU 首帧: {:.1}%, 内存 {:.1}%, 进程 {} 个", second.cpu.total_pct,
            second.memory.used_bytes as f64 / second.memory.total_bytes as f64 * 100.0, procs.len());
    }

    #[test]
    fn phase2_collects_real_network_and_privacy_state() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("db/schema.sql")).unwrap();
        let geoip = crate::collector::network::GeoIpDb::empty();
        let mut processes = crate::collector::Collector::new().sample_processes();
        let meta = processes.iter().map(|p| (
            p.pid,
            crate::collector::network::ProcessMeta {
                name: p.name.clone(), path: p.path.clone(), signed: p.signed, signer: p.signer.clone(),
            },
        )).collect::<std::collections::HashMap<_, _>>();
        let mut net = crate::collector::network::NetworkCollector::default();
        let snap = net.collect(&geoip, &[], &meta, &conn, false).unwrap();
        assert!(snap.total_connections > 0, "应枚举到真实网络连接");
        assert_eq!(snap.bytes_capability.status, crate::types::CapabilityStatus::Limited);
        assert_eq!(snap.geoip.status, crate::types::CapabilityStatus::Unsupported);
        println!(
            "真实网络: 连接 {} / 公网 {} / 监听 {} / 非常用端口 {} / 聚合进程 {} | GeoIP={:?}",
            snap.total_connections, snap.public_connections, snap.listening_count,
            snap.unusual_port_count, snap.processes.len(), snap.geoip.reason
        );

        let rules = crate::security::remote::RemoteRuleSet::load();
        let privacy = crate::security::collect_privacy(&conn, &rules, &meta, &snap.connections, &[], &geoip).unwrap();
        println!(
            "真实隐私: 远控匹配 {} / 外设活动 cam={} mic={} / 监听端口 {} / 共享 {} / 事件 {} / 启发式 {} / 新告警 {}",
            privacy.remote_tools.len() + privacy.remote_services.len(),
            privacy.devices.webcam_active.len(), privacy.devices.microphone_active.len(),
            privacy.open_ports.len(), privacy.shares.len(), privacy.events.len(),
            privacy.heuristics.len(), privacy.alerts_generated
        );
        println!(
            "权限降级: WTS={:?} 外设={:?} 共享={:?}({:?}) 事件={:?}({:?})",
            privacy.remote_sessions_capability.status, privacy.devices.consent_capability.status,
            privacy.shares_capability.status, privacy.shares_capability.reason,
            privacy.events_capability.status, privacy.events_capability.reason
        );
        for cap in [&privacy.remote_sessions_capability, &privacy.devices.consent_capability,
            &privacy.devices.screen_capture_capability, &privacy.shares_capability, &privacy.events_capability] {
            if cap.status != crate::types::CapabilityStatus::Full {
                assert!(cap.reason.is_some(), "受限能力必须附原因");
            }
        }
        processes.clear();
    }

    #[test]
    fn capability_degradation_always_explains_reason() {
        let identity = platform::current().identity().unwrap();
        let security = platform::current().security_status();
        for cap in [&security.firewall_enabled, &security.defender_enabled] {
            if cap.status != crate::types::CapabilityStatus::Full {
                assert!(cap.reason.as_ref().is_some_and(|r| !r.is_empty()), "受限能力必须给出原因");
            }
        }
        println!("权限状态: is_admin={} | 防火墙={:?} {:?} | Defender={:?} {:?}",
            identity.is_admin, security.firewall_enabled.status, security.firewall_enabled.reason,
            security.defender_enabled.status, security.defender_enabled.reason);
    }

    #[test]
    fn phase3_maintenance_baseline_rules_and_audit_work_on_real_machine() {
        use crate::{
            config, db, guard,
            maintenance::{backup, cleanup, smart},
            types::{Confidence, RiskLevel},
        };
        let data_dir = std::env::temp_dir().join(format!("lg-phase3-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data_dir);
        std::fs::create_dir_all(&data_dir).unwrap();
        let conn = db::init(&data_dir.join(config::DB_FILE), 30).unwrap();

        // 1) 清理预览：基于真实 %TEMP% 扫描，带安全边界与原因
        let preview = cleanup::preview(&data_dir);
        println!("真实清理预览: 分类 {} / 文件 {} / 字节 {}",
            preview.categories.len(), preview.total_files, preview.total_bytes);
        assert!(!preview.categories.is_empty());

        // 2) 备份创建 → SHA-256 校验 → 恢复（覆盖前自动安全副本）
        let archive = backup::create_backup(&data_dir, &[]).unwrap();
        let verified = backup::verify_backup(std::path::Path::new(&archive.path)).unwrap();
        assert_eq!(verified.valid, true, "本地备份归档校验应通过");
        guard::audit(&conn, "live_marker", "before_restore", "success", Some("阶段3实机验证")).unwrap();
        let restored = backup::restore_backup(&data_dir, std::path::Path::new(&archive.path)).unwrap();
        assert!(restored.safety_copy.as_deref().is_some_and(|s| !s.is_empty()), "恢复前必须留存当前数据库安全副本");
        assert!(restored.restart_required);
        println!("真实备份: {} ({} 字节, {} 条目) | 校验={} | 已暂存待恢复文件 | 安全副本={:?}",
            archive.filename, archive.size_bytes, archive.entries, verified.valid, restored.safety_copy);
        // 关闭当前连接（模拟退出），下次启动时应用待恢复数据库
        drop(conn);
        assert!(backup::apply_pending_restore(&data_dir).unwrap());
        let conn = db::init(&data_dir.join(config::DB_FILE), 30).unwrap();

        // 3) 启动项/服务/计划任务真实枚举与基线快照对比（哈希校验通过）
        let startup = crate::engine::baseline::collect_startup_snapshot();
        let entry = crate::engine::baseline::save_baseline(&conn, "阶段3实机验证").unwrap();
        let diff = crate::engine::baseline::compare_baseline(&conn, entry.id).unwrap();
        assert_eq!(diff.baseline_label, "阶段3实机验证");
        println!("真实基线与启动项: 启动项 {} / 服务 {} / 计划任务 {} | 对比 diff 新增 {} 消失 {} 变更 {}",
            startup.items.len(), startup.services.len(), startup.scheduled_tasks.len(),
            diff.added.len(), diff.removed.len(), diff.changed.len());

        // 4) 告警规则持久化、冷却与停用生效
        let rules = db::get_alert_rules(&conn).unwrap();
        assert_eq!(rules.len(), 6);
        let mut cpu = rules.iter().find(|r| r.id == "cpu_high").cloned().unwrap();
        cpu.threshold = 88.0;
        cpu.cooldown_secs = 1200;
        db::update_alert_rule(&conn, &cpu).unwrap();
        assert_eq!(db::get_alert_rules(&conn).unwrap().iter().find(|r| r.id == "cpu_high").unwrap().threshold, 88.0);
        assert!(db::insert_alert_if_cooled(&conn, "cpu_high", RiskLevel::Warning, Confidence::High,
            "t", "e", "a", "live_test", 60).unwrap());
        assert!(!db::insert_alert_if_cooled(&conn, "cpu_high", RiskLevel::Warning, Confidence::High,
            "t", "e", "a", "live_test", 60).unwrap(), "冷却期内不得重复写告警");
        cpu.enabled = false;
        db::update_alert_rule(&conn, &cpu).unwrap();
        assert!(!db::insert_alert_if_cooled(&conn, "cpu_high", RiskLevel::Warning, Confidence::High,
            "t", "e", "a", "live_test", 60).unwrap(), "停用规则不得写告警");

        // 5) 高危确认令牌与审计闭环
        let token = crate::TOKEN_STORE.issue("purge_old_data", "30 天", "清理历史指标", "无").unwrap();
        crate::TOKEN_STORE.verify(&token.token, "purge_old_data", "30 天").unwrap();
        guard::audit(&conn, "purge_old_data", "30 天", "success", Some("live_verified=1")).unwrap();
        let logs = db::get_audit_logs(&conn, 20).unwrap();
        assert!(logs.iter().any(|l| l.action == "purge_old_data" && l.result == "success"));

        // 6) S.M.A.R.T 只读探测：受限时必须有明确原因
        let disks = smart::probe();
        println!("真实磁盘探测: {} 块 | 能力={:?} {:?}",
            disks.disks.len(), disks.capability.status, disks.capability.reason);
        if disks.capability.status != crate::types::CapabilityStatus::Full {
            assert!(disks.capability.reason.is_some(), "受限探测必须附原因");
        }
        drop(conn);
        let _ = std::fs::remove_dir_all(&data_dir);
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let bootstrap = config::load_bootstrap();
    let data_dir = state::resolve_data_dir();
    let runtime_config = state::load_config(&data_dir);
    if let Err(e) = maintenance::backup::apply_pending_restore(&data_dir) {
        eprintln!("[LocalGuard] 待恢复数据库应用失败，已保留暂存文件: {e}");
    }
    let conn = match db::init(&data_dir.join(config::DB_FILE), runtime_config.retention_days) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[LocalGuard] 初始化本地数据库失败，请检查数据目录权限: {e}");
            return;
        }
    };
    let state = Arc::new(AppState::new(conn, data_dir, runtime_config, bootstrap));
    spawn_background_sampler(state.clone());

    // 安全状态与系统身份预热与采样并行，避免阻塞首帧指标写入
    {
        let warm = state.clone();
        let spawned = std::thread::Builder::new()
            .name("localguard-warmup".into())
            .spawn(move || {
                let security = warm.platform.security_status();
                *warm.security_cache.lock() = Some(security);
                if let Ok(identity) = warm.platform.identity() {
                    *warm.system_cache.lock() = Some(identity);
                }
            });
        if let Err(e) = spawned {
            eprintln!("[LocalGuard] 启动预热线程失败，安全状态将按需采集: {e}");
        }
    }

    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .manage(state)
        .on_window_event(|window, event| {
            use tauri::Manager;
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let close_to_tray = window
                    .app_handle()
                    .try_state::<Arc<AppState>>()
                    .map(|s| s.bootstrap.lock().close_to_tray.unwrap_or(true))
                    .unwrap_or(true);
                if close_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .setup(|app| {
            tray::setup(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_dashboard,
            commands::get_resources,
            commands::get_processes,
            commands::get_history,
            commands::get_sample_status,
            commands::set_sample_interval,
            commands::get_settings,
            commands::set_retention_days,
            commands::request_elevate,
            commands::verify_process_signature,
            commands::network::get_network_snapshot,
            commands::network::list_whitelist,
            commands::network::add_whitelist,
            commands::network::remove_whitelist,
            commands::network::export_connections,
            commands::network::get_alerts,
            commands::privacy::get_privacy_snapshot,
            commands::config::set_data_dir,
            commands::config::reset_data_dir,
            commands::config::set_geoip_path,
            commands::config::reload_remote_rules,
            commands::maintenance::get_cleanup_preview,
            commands::maintenance::request_cleanup_token,
            commands::maintenance::execute_cleanup,
            commands::maintenance::list_backups,
            commands::maintenance::create_backup,
            commands::maintenance::verify_backup,
            commands::maintenance::request_restore_token,
            commands::maintenance::restore_backup,
            commands::maintenance::hash_file,
            commands::maintenance::scan_files,
            commands::maintenance::get_smart_status,
            commands::maintenance::get_maintenance_counts,
            commands::maintenance::purge_old_data,
            commands::maintenance::request_clear_history_token,
            commands::maintenance::clear_all_history,
            commands::maintenance::request_secure_delete_token,
            commands::maintenance::secure_delete_file,
            commands::maintenance::export_full_report,
            commands::baseline::get_startup_snapshot,
            commands::baseline::verify_startup_signatures,
            commands::baseline::request_startup_toggle_token,
            commands::baseline::toggle_startup_item,
            commands::baseline::list_baselines,
            commands::baseline::save_baseline,
            commands::baseline::compare_baseline,
            commands::baseline::request_delete_baseline_token,
            commands::baseline::delete_baseline,
            commands::alerts::list_alerts,
            commands::alerts::set_alerts_acknowledged,
            commands::alerts::list_alert_rules,
            commands::alerts::save_alert_rule,
            commands::alerts::list_audit_logs,
            commands::emergency::request_emergency_token,
            commands::emergency::open_in_explorer,
            commands::emergency::terminate_process,
            commands::emergency::suspend_process,
            commands::emergency::resume_process,
            commands::emergency::firewall_block_program,
            commands::emergency::firewall_unblock_program,
            commands::emergency::list_firewall_blocks,
            commands::tray::get_tray_settings,
            commands::tray::set_tray_settings,
            commands::tray::set_sampling_paused,
            commands::tray::show_main_window,
        ])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("[LocalGuard] 应用运行失败: {e}");
    }
}
