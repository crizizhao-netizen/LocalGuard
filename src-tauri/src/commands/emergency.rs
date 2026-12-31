use std::{path::{Path, PathBuf}, process::{Command, Stdio}, sync::Arc};

use tauri::State;

use crate::{
    error::{AppError, AppResult},
    guard,
    state::AppState,
    types::{CapabilityInfo, ConfirmToken, FirewallBlockRule, FirewallBlocksResponse},
};

const BLOCK_PREFIX: &str = "LocalGuard_Block_";
const CRITICAL_PROCESS_NAMES: &[&str] = &[
    "system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
    "winlogon.exe", "localguard.exe",
];

#[cfg(windows)]
#[link(name = "ntdll")]
extern "system" {
    fn NtSuspendProcess(handle: *mut std::ffi::c_void) -> i32;
    fn NtResumeProcess(handle: *mut std::ffi::c_void) -> i32;
}

fn is_critical_pid(pid: u32) -> bool {
    pid <= 4 || pid == std::process::id()
}

fn validate_process_name(pid: u32) -> AppResult<String> {
    if is_critical_pid(pid) {
        return Err(AppError::InvalidArg("禁止处置系统核心进程或 LocalGuard 自身进程".into()));
    }
    let procs = crate::collector::Collector::new().sample_processes();
    let Some(p) = procs.into_iter().find(|p| p.pid == pid) else {
        return Err(AppError::InvalidArg("目标进程不存在".into()));
    };
    if CRITICAL_PROCESS_NAMES.contains(&p.name.to_lowercase().as_str()) {
        return Err(AppError::InvalidArg("禁止处置 Windows 关键系统进程".into()));
    }
    Ok(format!("{}({})", p.name, pid))
}

#[tauri::command]
pub fn request_emergency_token(action: String, target: String) -> AppResult<ConfirmToken> {
    let allowed = ["terminate_process", "suspend_process", "resume_process", "firewall_block", "firewall_unblock"];
    if !allowed.contains(&action.as_str()) {
        return Err(AppError::InvalidArg("不支持的应急处置动作".into()));
    }
    let (impact, rollback) = guard::impact_and_rollback(&action, &target);
    crate::TOKEN_STORE.issue(&action, &target, &impact, &rollback)
}

#[tauri::command]
pub fn open_in_explorer(path: String) -> AppResult<String> {
    let p = PathBuf::from(&path);
    if !p.exists() {
        return Err(AppError::InvalidArg("目标路径不存在".into()));
    }
    let canonical = std::fs::canonicalize(&p)?;
    #[cfg(windows)]
    {
        // 参数作为单个独立参数传入，不经过 shell 解析；Windows 路径不允许包含引号
        let arg = format!("/select,\"{}\"", canonical.display());
        Command::new("explorer.exe")
            .arg(arg)
            .spawn()
            .map_err(|e| AppError::Collector(format!("打开资源管理器失败: {e}")))?;
    }
    Ok(canonical.to_string_lossy().to_string())
}

#[cfg(windows)]
fn open_process(pid: u32, access: windows::Win32::System::Threading::PROCESS_ACCESS_RIGHTS)
    -> AppResult<windows::Win32::Foundation::HANDLE>
{
    use windows::Win32::{Foundation::BOOL, System::Threading::OpenProcess};
    unsafe { OpenProcess(access, BOOL(0), pid) }
        .map_err(|e| AppError::Collector(format!("OpenProcess 失败（需要管理员权限或受保护进程）: {e}")))
}

#[cfg(windows)]
fn terminate_pid(pid: u32) -> AppResult<()> {
    use windows::Win32::{Foundation::CloseHandle, System::Threading::{TerminateProcess, PROCESS_TERMINATE}};
    let handle = open_process(pid, PROCESS_TERMINATE)?;
    let res = unsafe { TerminateProcess(handle, 1) };
    unsafe { let _ = CloseHandle(handle); }
    res.map_err(|e| AppError::Collector(format!("TerminateProcess 失败: {e}")))
}

#[cfg(not(windows))]
fn terminate_pid(_pid: u32) -> AppResult<()> {
    Err(AppError::Unsupported("当前系统不支持 Windows 进程终止".into()))
}

#[cfg(windows)]
fn suspend_or_resume_pid(pid: u32, suspend: bool) -> AppResult<()> {
    use windows::Win32::{Foundation::CloseHandle, System::Threading::{PROCESS_SUSPEND_RESUME, PROCESS_QUERY_LIMITED_INFORMATION}};
    let handle = open_process(pid, PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION)?;
    let status = unsafe { if suspend { NtSuspendProcess(handle.0) } else { NtResumeProcess(handle.0) } };
    unsafe { let _ = CloseHandle(handle); }
    if status == 0 { Ok(()) } else { Err(AppError::Collector(format!("Nt{}Process 失败 (NTSTATUS=0x{:x})", if suspend { "Suspend" } else { "Resume" }, status as u32))) }
}

#[cfg(not(windows))]
fn suspend_or_resume_pid(_pid: u32, _suspend: bool) -> AppResult<()> {
    Err(AppError::Unsupported("当前系统不支持 Windows 进程挂起/恢复".into()))
}

#[tauri::command]
pub fn terminate_process(state: State<'_, Arc<AppState>>, pid: u32, token: String) -> AppResult<String> {
    let target = pid.to_string();
    crate::TOKEN_STORE.verify(&token, "terminate_process", &target)?;
    let label = validate_process_name(pid)?;
    let result = terminate_pid(pid);
    let conn = state.db.lock();
    match &result {
        Ok(()) => {
            let msg = format!("已强制结束进程 {label}");
            guard::audit(&conn, "terminate_process", &target, "success", Some(&msg))?;
            Ok(msg)
        }
        Err(e) => {
            guard::audit(&conn, "terminate_process", &target, "failed", Some(&e.to_string()))?;
            Err(AppError::Collector(e.to_string()))
        }
    }
}

#[tauri::command]
pub fn suspend_process(state: State<'_, Arc<AppState>>, pid: u32, token: String) -> AppResult<String> {
    let target = pid.to_string();
    crate::TOKEN_STORE.verify(&token, "suspend_process", &target)?;
    let label = validate_process_name(pid)?;
    let result = suspend_or_resume_pid(pid, true);
    let conn = state.db.lock();
    match &result {
        Ok(()) => {
            let msg = format!("已挂起进程 {label}（可调用 resume_process 恢复）");
            guard::audit(&conn, "suspend_process", &target, "success", Some(&msg))?;
            Ok(msg)
        }
        Err(e) => {
            guard::audit(&conn, "suspend_process", &target, "failed", Some(&e.to_string()))?;
            Err(AppError::Collector(e.to_string()))
        }
    }
}

#[tauri::command]
pub fn resume_process(state: State<'_, Arc<AppState>>, pid: u32, token: String) -> AppResult<String> {
    let target = pid.to_string();
    crate::TOKEN_STORE.verify(&token, "resume_process", &target)?;
    let label = validate_process_name(pid)?;
    let result = suspend_or_resume_pid(pid, false);
    let conn = state.db.lock();
    match &result {
        Ok(()) => {
            let msg = format!("已恢复进程 {label}");
            guard::audit(&conn, "resume_process", &target, "success", Some(&msg))?;
            Ok(msg)
        }
        Err(e) => {
            guard::audit(&conn, "resume_process", &target, "failed", Some(&e.to_string()))?;
            Err(AppError::Collector(e.to_string()))
        }
    }
}

fn validate_firewall_program(path: &str) -> AppResult<PathBuf> {
    let p = PathBuf::from(path.trim());
    if !p.is_absolute() || p.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir)) {
        return Err(AppError::InvalidArg("防火墙规则目标必须是绝对路径".into()));
    }
    if path.chars().any(|c| c.is_control() || matches!(c, '"' | '<' | '>' | '|' | '?' | '*')) {
        return Err(AppError::InvalidArg("程序路径包含非法字符".into()));
    }
    if crate::config::is_system_critical(&p) {
        return Err(AppError::InvalidArg("禁止为系统关键目录程序创建阻断规则".into()));
    }
    if !p.is_file() {
        return Err(AppError::InvalidArg("目标程序文件不存在".into()));
    }
    let canonical = std::fs::canonicalize(&p)?;
    if let Ok(exe) = std::env::current_exe() {
        if canonical == exe {
            return Err(AppError::InvalidArg("禁止阻断 LocalGuard 自身".into()));
        }
    }
    Ok(canonical)
}

fn run_netsh(args: &[&str]) -> AppResult<String> {
    let mut child = Command::new("netsh.exe")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::Collector(format!("启动 netsh 失败: {e}")))?;
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        use std::io::Read;
        if let Some(ref mut o) = stdout { let _ = o.read_to_string(&mut s); }
        s
    });
    let err_reader = std::thread::spawn(move || {
        let mut s = String::new();
        use std::io::Read;
        if let Some(ref mut e) = stderr { let _ = e.read_to_string(&mut s); }
        s
    });
    let status = child.wait().map_err(|e| AppError::Collector(format!("netsh 执行失败: {e}")))?;
    let out = reader.join().unwrap_or_default();
    let err = err_reader.join().unwrap_or_default();
    if status.success() {
        Ok(out)
    } else {
        Err(AppError::Collector(format!("netsh 返回失败：{}", err.trim().chars().take(300).collect::<String>())))
    }
}

fn block_rule_name(path: &Path) -> String {
    let digest = crate::maintenance::cleanup::selection_digest(&[path.to_string_lossy().to_string()]);
    format!("{BLOCK_PREFIX}{digest}")
}

#[tauri::command]
pub fn firewall_block_program(state: State<'_, Arc<AppState>>, path: String, token: String) -> AppResult<String> {
    crate::TOKEN_STORE.verify(&token, "firewall_block", &path)?;
    let canonical = validate_firewall_program(&path)?;
    let program = canonical.to_string_lossy().to_string();
    let name = block_rule_name(&canonical);
    let res = run_netsh(&[
        "advfirewall", "firewall", "add", "rule",
        &format!("name={name}"), "dir=out", "action=block",
        &format!("program={program}"), "enable=yes",
    ]);
    let conn = state.db.lock();
    match &res {
        Ok(_) => {
            let msg = format!("已创建临时出站阻断规则 {name}（目标 {program}）");
            guard::audit(&conn, "firewall_block", &program, "success", Some(&msg))?;
            Ok(msg)
        }
        Err(e) => {
            guard::audit(&conn, "firewall_block", &program, "failed", Some(&e.to_string()))?;
            Err(AppError::Collector(e.to_string()))
        }
    }
}

fn validate_rule_name(name: &str) -> AppResult<()> {
    if !name.starts_with(BLOCK_PREFIX)
        || name.len() > 80
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(AppError::InvalidArg("仅允许撤销 LocalGuard_Block_ 前缀的临时阻断规则".into()));
    }
    Ok(())
}

#[tauri::command]
pub fn firewall_unblock_program(state: State<'_, Arc<AppState>>, rule_name: String, token: String) -> AppResult<String> {
    crate::TOKEN_STORE.verify(&token, "firewall_unblock", &rule_name)?;
    validate_rule_name(&rule_name)?;
    let res = run_netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={rule_name}")]);
    let conn = state.db.lock();
    match &res {
        Ok(_) => {
            let msg = format!("已撤销临时出站阻断规则 {rule_name}");
            guard::audit(&conn, "firewall_unblock", &rule_name, "success", Some(&msg))?;
            Ok(msg)
        }
        Err(e) => {
            guard::audit(&conn, "firewall_unblock", &rule_name, "failed", Some(&e.to_string()))?;
            Err(AppError::Collector(e.to_string()))
        }
    }
}

#[cfg(windows)]
pub fn collect_firewall_blocks() -> FirewallBlocksResponse {
    const SCRIPT: &str = "$x=Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_.Name -like 'LocalGuard_Block_*' } | ForEach-Object { $p=$_ | Get-NetFirewallApplicationFilter; [pscustomobject]@{Name=$_.Name; Enabled=[string]$_.Enabled; Action=[string]$_.Action; Program=[string]$p.Program} } | ConvertTo-Json -Compress; if (-not $x) { Write-Output '[]' } else { Write-Output $x }";
    let wrapped = format!("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {SCRIPT}");
    let Ok(out) = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &wrapped])
        .output()
    else {
        return FirewallBlocksResponse {
            rules: vec![],
            capability: CapabilityInfo::limited("需要管理员权限或当前系统不支持读取防火墙规则"),
        };
    };
    if !out.status.success() {
        return FirewallBlocksResponse {
            rules: vec![],
            capability: CapabilityInfo::limited("读取防火墙规则失败：需要管理员权限"),
        };
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return FirewallBlocksResponse { rules: vec![], capability: CapabilityInfo::full() };
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Raw { name: String, enabled: Option<String>, action: Option<String>, program: Option<String> }
    let parsed = serde_json::from_str::<Vec<Raw>>(trimmed)
        .or_else(|_| serde_json::from_str::<Raw>(trimmed).map(|r| vec![r]));
    match parsed {
        Ok(list) => FirewallBlocksResponse {
            rules: list.into_iter().map(|r| FirewallBlockRule {
                name: r.name,
                program: r.program.filter(|s| !s.is_empty() && s != "Any"),
                action: r.action,
                enabled: r.enabled.as_deref() == Some("True"),
            }).collect(),
            capability: CapabilityInfo::full(),
        },
        Err(_) => FirewallBlocksResponse {
            rules: vec![],
            capability: CapabilityInfo::limited("无法解析防火墙规则输出（需要管理员权限）"),
        },
    }
}

#[cfg(not(windows))]
pub fn collect_firewall_blocks() -> FirewallBlocksResponse {
    FirewallBlocksResponse {
        rules: vec![],
        capability: CapabilityInfo::unsupported("当前系统不支持 Windows 防火墙"),
    }
}

#[tauri::command]
pub fn list_firewall_blocks() -> AppResult<FirewallBlocksResponse> {
    Ok(collect_firewall_blocks())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_critical_processes_and_self() {
        assert!(is_critical_pid(0));
        assert!(is_critical_pid(4));
        assert!(is_critical_pid(std::process::id()));
        assert!(validate_process_name(4).is_err());
        assert!(validate_process_name(std::process::id()).is_err());
        assert!(validate_process_name(9_999_999).is_err());
    }

    #[test]
    fn rejects_unprefixed_firewall_rule_names() {
        assert!(validate_rule_name("LocalGuard_Block_abcdef").is_ok());
        assert!(validate_rule_name("MaliciousRule").is_err());
        assert!(validate_rule_name("LocalGuard_Block_a;delete").is_err());
    }

    #[test]
    fn rejects_invalid_firewall_program_paths() {
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        assert!(validate_firewall_program(&PathBuf::from(sys).join("System32").join("cmd.exe").to_string_lossy()).is_err());
        assert!(validate_firewall_program("relative.exe").is_err());
        assert!(validate_firewall_program(r"C:\bad?name.exe").is_err());
    }
}
