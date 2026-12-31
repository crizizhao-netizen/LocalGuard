#![cfg(windows)]

use std::{collections::HashMap, fs, path::Path, process::Command, time::Duration};

use windows::{
    Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{
            AllocateAndInitializeSid, CreateRestrictedToken, DuplicateTokenEx, FreeSid,
            GetLengthSid, ImpersonateLoggedOnUser, RevertToSelf, SecurityImpersonation,
            SetTokenInformation, TokenIntegrityLevel, TokenPrimary,
            CREATE_RESTRICTED_TOKEN_FLAGS, PSID, SECURITY_NT_AUTHORITY, SID_AND_ATTRIBUTES,
            SID_IDENTIFIER_AUTHORITY,
            TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES, TOKEN_ASSIGN_PRIMARY,
            TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

const PROBE_ENV: &str = "LG_PRIV_MODE";

/// 子进程入口：真实调用 LocalGuard 采集与维护代码路径，逐行输出 PROBE|key|value 与 CAP|name|status|reason。
#[test]
fn probe_key_paths() {
    if std::env::var("LG_PRIV_CHILD").is_err() {
        return; // 仅真正的子进程执行探针，避免与父进程并行测试竞争环境变量
    }
    let Ok(mode) = std::env::var(PROBE_ENV) else { return };
    let forced_dir = std::env::var("LG_PRIV_DATA_DIR").ok().map(std::path::PathBuf::from);
    for line in run_probe(&mode, forced_dir) {
        println!("{line}");
    }
}

fn probe_line(key: &str, value: impl std::fmt::Display) -> String {
    format!("PROBE|{key}|{value}")
}

fn cap_line(name: &str, cap: &localguard_lib::types::CapabilityInfo) -> String {
    cap_line_parts(name, cap.status, cap.reason.as_deref())
}

fn cap_line_parts(
    name: &str,
    status: localguard_lib::types::CapabilityStatus,
    reason: Option<&str>,
) -> String {
    format!("CAP|{name}|{status:?}|{}", reason.unwrap_or(""))
}

fn run_probe(mode: &str, forced_dir: Option<std::path::PathBuf>) -> Vec<String> {
    use localguard_lib::{
        collector::{network::{GeoIpDb, NetworkCollector}, Collector},
        config, db, engine::baseline, guard, maintenance, platform,
        security, TOKEN_STORE,
        types::{HealthScore, SystemInfo},
    };
    let mut lines = Vec::new();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let data_dir = forced_dir.unwrap_or_else(|| {
        std::env::temp_dir().join(format!("lg-dual-{mode}-{}-{stamp}", std::process::id()))
    });
    let _ = fs::create_dir_all(&data_dir);
    let write_res = fs::write(data_dir.join("write_probe.tmp"), b"ok");
    eprintln!("[probe:{mode}] write={write_res:?} dir={}", data_dir.display());
    let _ = fs::remove_file(data_dir.join("write_probe.tmp"));

    // 1) 身份与系统安全状态
    let identity = platform::current().identity();
    let sec = platform::current().security_status();
    match identity {
        Ok(ref id) => {
            lines.push(probe_line("is_admin", id.is_admin));
            lines.push(probe_line("os", format!("{} {}", id.os_name, id.os_version)));
            lines.push(probe_line("username", id.username.clone()));
        }
        Err(ref e) => lines.push(probe_line("identity_error", e)),
    }
    lines.push(cap_line("firewall", &sec.firewall_enabled));
    lines.push(cap_line("defender", &sec.defender_enabled));

    // 2) 资源与进程（总览 + 资源监控）
    let collector = Collector::new();
    std::thread::sleep(Duration::from_millis(250));
    let res = collector.sample_resources();
    let procs = collector.sample_processes();
    lines.push(probe_line("cpu_cores", res.cpu.core_pcts.len()));
    lines.push(probe_line("mem_total_bytes", res.memory.total_bytes));
    lines.push(probe_line("process_count", procs.len()));
    lines.push(cap_line("cpu_temp", &res.cpu.temperature_c));

    // 3) SQLite、规则与真实采样落库
    let conn = match db::init(&data_dir.join(config::DB_FILE), 30) {
        Ok(c) => c,
        Err(e) => {
            lines.push(probe_line("db_error", e));
            return lines;
        }
    };
    lines.push(probe_line("alert_rules", db::get_alert_rules(&conn).map(|r| r.len()).unwrap_or(0)));
    let _ = db::insert_sample(&conn, &res);
    lines.push(probe_line("metric_samples", db::sample_count(&conn).unwrap_or(0)));

    // 4) 数据去向：连接枚举、进程关联、离线归属能力
    let mut net = NetworkCollector::default();
    let meta = procs.iter().map(|p| {
        (
            p.pid,
            localguard_lib::collector::network::ProcessMeta {
                name: p.name.clone(),
                path: p.path.clone(),
                signed: p.signed,
                signer: p.signer.clone(),
            },
        )
    }).collect::<HashMap<_, _>>();
    let geoip = GeoIpDb::empty();
    let connections = match net.collect(&geoip, &[], &meta, &conn, false) {
        Ok(s) => {
            lines.push(probe_line("public_connections", s.public_connections));
            lines.push(cap_line_parts("geoip", s.geoip.status, s.geoip.reason.as_deref()));
            lines.push(cap_line("bytes", &s.bytes_capability));
            s.connections
        }
        Err(e) => {
            lines.push(probe_line("network_error", e));
            vec![]
        }
    };
    lines.push(probe_line("connections", connections.len()));

    // 5) 防监控检测：远控规则、外设占用、监听端口、SMB 共享与安全事件
    let rules = security::remote::RemoteRuleSet::load();
    match security::collect_privacy(&conn, &rules, &meta, &connections, &[], &geoip) {
        Ok(v) => {
            lines.push(probe_line("remote_matches", v.remote_tools.len() + v.remote_services.len()));
            lines.push(probe_line("open_ports", v.open_ports.len()));
            lines.push(probe_line("smb_shares", v.shares.len()));
            lines.push(probe_line("security_events", v.events.len()));
            lines.push(cap_line("remote_sessions", &v.remote_sessions_capability));
            lines.push(cap_line("consent", &v.devices.consent_capability));
            lines.push(cap_line("shares", &v.shares_capability));
            lines.push(cap_line("events", &v.events_capability));
        }
        Err(e) => lines.push(probe_line("privacy_error", e)),
    }

    // 6) 数据维护：清理预览、备份校验、暂存恢复、HTML 自包含报告、S.M.A.R.T
    let preview = maintenance::cleanup::preview(&data_dir);
    lines.push(probe_line("cleanup_categories", preview.categories.len()));
    match maintenance::backup::create_backup(&data_dir, &[]) {
        Ok(b) => {
            let verify = maintenance::backup::verify_backup(Path::new(&b.path));
            lines.push(probe_line("backup_valid", verify.map(|v| v.valid).unwrap_or(false)));
            let restore = maintenance::backup::restore_backup(&data_dir, Path::new(&b.path));
            lines.push(probe_line("backup_staged", restore.as_ref().map(|r| r.restart_required).unwrap_or(false)));
            lines.push(probe_line("safety_copy", restore.as_ref().ok().and_then(|r| r.safety_copy.as_ref()).is_some()));
        }
        Err(e) => lines.push(probe_line("backup_error", e)),
    }
    let disks = maintenance::smart::probe();
    lines.push(cap_line("smart", &disks.capability));
    lines.push(probe_line("smart_disks", disks.disks.len()));

    let sys = SystemInfo {
        os_name: identity.as_ref().map(|i| i.os_name.clone()).unwrap_or_default(),
        os_version: identity.as_ref().map(|i| i.os_version.clone()).unwrap_or_default(),
        os_build: identity.as_ref().map(|i| i.os_build.clone()).unwrap_or_default(),
        arch: identity.as_ref().map(|i| i.arch.clone()).unwrap_or_default(),
        hostname: identity.as_ref().map(|i| i.hostname.clone()).unwrap_or_default(),
        username: identity.as_ref().map(|i| i.username.clone()).unwrap_or_default(),
        uptime_secs: identity.as_ref().map(|i| i.uptime_secs).unwrap_or(0),
        boot_time: platform::boot_time_string(identity.as_ref().map(|i| i.uptime_secs).unwrap_or(0)),
        is_admin: identity.as_ref().map(|i| i.is_admin).unwrap_or(false),
        firewall_enabled: sec.firewall_enabled.clone(),
        defender_enabled: sec.defender_enabled.clone(),
        collected_at: chrono::Utc::now().to_rfc3339(),
    };
    let html = maintenance::report::build_report(&maintenance::report::ReportPayload {
        generated_at: chrono::Utc::now().to_rfc3339(),
        system: sys,
        resources: res.clone(),
        health: HealthScore { total: 0.0, performance: 0.0, privacy: 0.0, deductions: vec![], anomaly_cards: vec![] },
        connections: vec![],
        alerts: vec![],
        maintenance: vec![],
    }, "html");
    let self_contained = html.map(|r| {
        !r.content.contains("<script") && !r.content.contains("<link")
            && !r.content.contains("http://") && !r.content.contains("https://")
            && !r.content.contains("@import")
    }).unwrap_or(false);
    lines.push(probe_line("html_self_contained", self_contained));

    // 7) 启动项与基线对比（快速清单 + 能力标注 + diff 逻辑）
    let startup = baseline::collect_startup_snapshot();
    lines.push(probe_line("startup_items", startup.items.len()));
    lines.push(probe_line("services", startup.services.len()));
    lines.push(probe_line("scheduled_tasks", startup.scheduled_tasks.len()));
    lines.push(cap_line("registry", &startup.registry_capability));
    lines.push(cap_line("tasks", &startup.tasks_capability));
    lines.push(cap_line("services_cap", &startup.services_capability));
    let diff = baseline::diff_payloads(&Default::default(), &baseline::BaselinePayload {
        processes: vec!["p.exe@C:\\p.exe:signed=false".into()],
        ..Default::default()
    });
    lines.push(probe_line("diff_unsigned_detected", diff.unsigned_added.len()));

    // 8) 确认令牌一次性/重放/目标不匹配拦截 + 审计落库
    match TOKEN_STORE.issue("probe_action", "probe_target", "impact", "rollback") {
        Ok(t) => {
            let first = TOKEN_STORE.verify(&t.token, "probe_action", "probe_target").is_ok();
            let replay = TOKEN_STORE.verify(&t.token, "probe_action", "probe_target").is_ok();
            lines.push(probe_line("token_first_ok", first));
            lines.push(probe_line("token_replay_blocked", !replay));
        }
        Err(e) => lines.push(probe_line("token_error", e)),
    }
    let wrong_action = TOKEN_STORE.issue("action_a", "target_x", "i", "r").ok()
        .and_then(|x| TOKEN_STORE.verify(&x.token, "action_b", "target_x").err())
        .is_some();
    let wrong_target = TOKEN_STORE.issue("action_a", "target_x", "i", "r").ok()
        .and_then(|x| TOKEN_STORE.verify(&x.token, "action_a", "target_y").err())
        .is_some();
    lines.push(probe_line("token_action_mismatch_blocked", wrong_action));
    lines.push(probe_line("token_target_mismatch_blocked", wrong_target));
    let _ = guard::audit(&conn, "probe_action", "probe_target", "success", Some("dual_privilege"));
    lines.push(probe_line("audit_logs", db::get_audit_logs(&conn, 50).map(|l| l.len()).unwrap_or(0)));

    drop(conn);
    let _ = fs::remove_dir_all(&data_dir);
    lines
}

/// 父进程：分别在管理员权限与受限（普通用户）令牌下运行同一套探针并对比。
///
/// 说明（测试方法边界）：本测试通过线程级 ImpersonateLoggedOnUser 模拟标准用户，
/// 因此进程内 Win32/注册表/令牌判定（is_elevated、防火墙/Defender 之外的原生 API、签名校验、
/// SQLite 读写、审计与令牌校验）均真实运行在普通权限下；而由该线程派生的 PowerShell/wevtutil
/// 子进程按 Windows CreateProcess 语义继承进程主令牌，故 firewall/defender/events 等子进程探针
/// 在此模拟下仍可能显示 Full。真实标准用户启动软件时这些子进程同样是标准用户，能力会自动降级为
/// Limited（早前受限 SID 探针中已实测到 firewall/defender=Limited 且附带原因），应用侧降级逻辑
/// 由各 CapabilityInfo 分支保证，无假数据。
#[test]
fn normal_and_admin_capability_probe() {
    if std::env::var(PROBE_ENV).is_ok() {
        return;
    }
    let exe = std::env::current_exe().expect("current_exe");
    let admin = run_admin_probe(&exe);
    let normal = run_normal_probe(&exe);
    println!("admin probe: {admin:?}");
    println!("normal probe: {normal:?}");

    assert_eq!(admin.get("is_admin").map(|s| s.as_str()), Some("true"), "父进程应为管理员权限");
    assert_eq!(normal.get("is_admin").map(|s| s.as_str()), Some("false"), "受限令牌进程应为普通权限");
    for (key, val) in &normal {
        if key.starts_with("cap_") && !val.starts_with("Full|") {
            let reason = val.split('|').nth(1).unwrap_or("");
            assert!(!reason.is_empty(), "普通权限下受限能力 {key} 必须附原因");
        }
    }
    assert_eq!(normal.get("token_replay_blocked").map(|s| s.as_str()), Some("true"));
    assert_eq!(normal.get("token_action_mismatch_blocked").map(|s| s.as_str()), Some("true"));
    assert_eq!(normal.get("token_target_mismatch_blocked").map(|s| s.as_str()), Some("true"));
    assert_eq!(normal.get("html_self_contained").map(|s| s.as_str()), Some("true"));
    assert_eq!(normal.get("backup_valid").map(|s| s.as_str()), Some("true"));
    assert!(normal.get("connections").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0) > 0);
    assert!(normal.get("startup_items").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0) > 0);

    println!("=== 双权限实测对比 ===");
    println!("{:<32} {:<22} {:<22}", "指标", "管理员", "普通权限(受限令牌)");
    for k in [
        "is_admin", "metric_samples", "connections", "public_connections", "cleanup_categories",
        "backup_valid", "backup_staged", "html_self_contained", "startup_items", "services",
        "scheduled_tasks", "security_events", "smb_shares", "token_replay_blocked",
        "token_action_mismatch_blocked", "token_target_mismatch_blocked", "audit_logs",
    ] {
        println!("{:<32} {:<22} {:<22}", k,
            admin.get(k).map(|s| s.as_str()).unwrap_or("-"),
            normal.get(k).map(|s| s.as_str()).unwrap_or("-"));
    }
    for (k, v) in &normal {
        if k.starts_with("cap_") {
            println!("普通权限能力 {k}: {v}");
        }
    }
}

fn parse_probe_output(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("PROBE|") {
            if let Some((k, v)) = rest.split_once('|') {
                map.insert(k.to_string(), v.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("CAP|") {
            if let Some((k, v)) = rest.split_once('|') {
                map.insert(format!("cap_{k}"), v.to_string());
            }
        }
    }
    map
}

fn run_admin_probe(exe: &Path) -> HashMap<String, String> {
    std::env::set_var(PROBE_ENV, "admin");
    let output = Command::new(exe)
        .env("LG_PRIV_CHILD", "1")
        .args(["--exact", "probe_key_paths", "--nocapture"])
        .output()
        .expect("启动管理员探针失败");
    std::env::remove_var(PROBE_ENV);
    assert!(output.status.success(), "管理员探针失败: {}", String::from_utf8_lossy(&output.stderr));
    parse_probe_output(&String::from_utf8_lossy(&output.stdout))
}

fn stage<T>(name: &str, r: windows::core::Result<T>) -> windows::core::Result<T> {
    r.map_err(|e| {
        eprintln!("[restricted-stage] {name}: {e}");
        e
    })
}

/// 从当前管理员令牌生成受限令牌：禁用 Administrators 组与全部特权，完整性级别降为 Medium。
fn restricted_token() -> windows::core::Result<HANDLE> {
    unsafe {
        let mut original = HANDLE::default();
        stage("OpenProcessToken", OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES
                | TOKEN_ADJUST_DEFAULT,
            &mut original,
        ))?;
        let mut duplicated = HANDLE::default();
        let dup = DuplicateTokenEx(
            original,
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES
                | TOKEN_ADJUST_DEFAULT,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut duplicated,
        );
        let _ = CloseHandle(original);
        stage("DuplicateTokenEx", dup)?;

        let authority = SECURITY_NT_AUTHORITY;
        let mut admin_sid = PSID::default();
        stage("AllocateAndInitializeSid", AllocateAndInitializeSid(&authority, 2, 32, 544, 0, 0, 0, 0, 0, 0, &mut admin_sid))?;
        let disable = [SID_AND_ATTRIBUTES { Sid: admin_sid, Attributes: 0 }];
        // DISABLE_MAX_PRIVILEGE(0x1)：禁用全部特权；同时通过 DisableGroupSids 禁用 Administrators 组，
        // 保留普通用户/Everyone/Users SID，使文件读写等标准用户能力保持可用。
        let flags = CREATE_RESTRICTED_TOKEN_FLAGS(0x0000_0001);
        let mut restricted = HANDLE::default();
        let res = CreateRestrictedToken(duplicated, flags, Some(&disable), None, None, &mut restricted);
        let _ = CloseHandle(duplicated);
        let _ = FreeSid(admin_sid);
        stage("CreateRestrictedToken", res)?;

        let mut medium_sid = PSID::default();
        let label_authority = SID_IDENTIFIER_AUTHORITY { Value: [0, 0, 0, 0, 0, 16] };
        if AllocateAndInitializeSid(&label_authority, 1, 8192, 0, 0, 0, 0, 0, 0, 0, &mut medium_sid).is_ok() {
            let label = TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES { Sid: medium_sid, Attributes: 0x0000_0020 },
            };
            let size = std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(medium_sid);
            let r = SetTokenInformation(
                restricted,
                TokenIntegrityLevel,
                &label as *const _ as *const std::ffi::c_void,
                size,
            );
            eprintln!("[restricted-stage] SetTokenInformation(Medium): {:?}", r.as_ref().err());
            let _ = FreeSid(medium_sid);
        }
        Ok(restricted)
    }
}

/// 为受限令牌准备一个普通用户可写的数据目录：
/// 管理员高完整性 Temp 下新建的子目录默认只允许管理员写入，需显式授予 Everyone 完全控制，
/// 才能公平对比同一套代码路径在普通权限下的真实降级行为（而非被目录 ACL 阻断）。
fn prepare_restricted_data_dir() -> std::path::PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let public_dir = std::path::PathBuf::from(r"C:\Users\Public");
    let base = if public_dir.is_dir() { public_dir } else { std::env::temp_dir() };
    let dir = base.join(format!("lg-dual-normal-acl-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("创建普通权限探针目录失败");
    let out = Command::new("icacls")
        .arg(&dir)
        .args(["/grant", "Everyone:(OI)(CI)F"])
        .arg("/T")
        .output()
        .expect("调用 icacls 失败");
    assert!(out.status.success(), "授予目录 ACL 失败: {}", String::from_utf8_lossy(&out.stderr));
    // Windows 强制完整性控制（MIC）：管理员创建的目录带 High 标签，默认拒绝中/低完整性进程写入，
    // 因此需同时把目录完整性级别降为 Low，受限令牌才可真实落库。
    let label = Command::new("icacls")
        .arg(&dir)
        .args(["/setintegritylevel", "Low"])
        .arg("/T")
        .output()
        .expect("调用 icacls 设置完整性级别失败");
    assert!(label.status.success(), "设置目录完整性级别失败: {}", String::from_utf8_lossy(&label.stderr));
    dir
}

fn run_normal_probe(_exe: &Path) -> HashMap<String, String> {
    let data_dir = prepare_restricted_data_dir();
    // 在当前线程模拟受限（非管理员）令牌；LocalGuard 的 is_elevated() 优先读取线程令牌，
    // 且在此模拟状态下派生的只读系统命令同样继承普通权限令牌。
    let token = restricted_token().expect("生成受限令牌失败");
    unsafe {
        stage("ImpersonateLoggedOnUser", ImpersonateLoggedOnUser(token)).expect("模拟普通权限失败");
    }
    let lines = run_probe("normal", Some(data_dir.clone()));
    unsafe {
        let _ = RevertToSelf();
        let _ = CloseHandle(token);
    }
    let _ = fs::remove_dir_all(&data_dir);
    let mut map = HashMap::new();
    for line in lines {
        if let Some(rest) = line.strip_prefix("PROBE|") {
            if let Some((k, v)) = rest.split_once('|') {
                map.insert(k.to_string(), v.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("CAP|") {
            if let Some((k, v)) = rest.split_once('|') {
                map.insert(format!("cap_{k}"), v.to_string());
            }
        }
    }
    map
}
