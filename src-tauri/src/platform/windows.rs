use std::{process::{Command, Stdio}, time::{Duration, Instant}};

use windows::{
    core::{w, HSTRING, PCWSTR},
    Win32::{
        Security::{
            AllocateAndInitializeSid, CheckTokenMembership, FreeSid, PSID, SECURITY_NT_AUTHORITY,
        },
        System::{
            Registry::{RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_LOCAL_MACHINE, KEY_READ},
            SystemInformation::GetTickCount64,
        },
        UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
    },
};

use crate::{
    error::AppResult,
    platform::{boot_time_string, Platform, PlatformIdentity, SecurityStatus},
    types::{CapabilityInfo, CapabilityStatus, SignatureInfo},
};

pub struct WindowsPlatform;

pub fn is_elevated() -> bool {
    // CheckTokenMembership 自动使用线程模拟令牌（若存在），否则使用进程主令牌；
    // 管理员组 SID 被禁用时返回 false，适合 UAC 与受限令牌双权限判定。
    unsafe {
        let authority = SECURITY_NT_AUTHORITY;
        let mut sid = PSID::default();
        if AllocateAndInitializeSid(&authority, 2, 32, 544, 0, 0, 0, 0, 0, 0, &mut sid).is_err() {
            return false;
        }
        let mut member = windows::Win32::Foundation::BOOL(0);
        let ok = CheckTokenMembership(None, sid, &mut member);
        let _ = FreeSid(sid);
        ok.is_ok() && member.0 != 0
    }
}

fn registry_value(subkey: &str, name: &str) -> Option<String> {
    use windows::Win32::System::Registry::{REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, REG_VALUE_TYPE};
    unsafe {
        let key_path = HSTRING::from(subkey);
        let mut key = std::mem::zeroed();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(key_path.as_wide().as_ptr()), 0, KEY_READ, &mut key).is_err() {
            return None;
        }
        let value_name = HSTRING::from(name);
        let mut buf = [0u8; 1024];
        let mut len = buf.len() as u32;
        let mut kind = REG_VALUE_TYPE::default();
        let result = RegQueryValueExW(
            key,
            PCWSTR(value_name.as_wide().as_ptr()),
            None,
            Some(&mut kind),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        );
        let _ = RegCloseKey(key);
        if result.is_err() {
            return None;
        }
        let data = &buf[..(len as usize).min(buf.len())];
        if kind == REG_DWORD && data.len() >= 4 {
            return Some(u32::from_ne_bytes(data[..4].try_into().ok()?).to_string());
        }
        if matches!(kind, REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ) {
            let units: Vec<u16> = data
                .chunks_exact(2)
                .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                .collect();
            return Some(String::from_utf16_lossy(&units).trim_end_matches('\0').to_string());
        }
        None
    }
}

/// 直接调用 powershell.exe 参数数组，不经过 cmd.exe / 字符串拼接执行。
pub(crate) fn run_readonly_ps(script: &str, timeout: Duration) -> Option<String> {
    let utf8_script = format!("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {script}");
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &utf8_script])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().ok().flatten() {
            if !status.success() {
                return None;
            }
            let mut bytes = Vec::new();
            use std::io::Read;
            child.stdout.take()?.read_to_end(&mut bytes).ok()?;
            return Some(String::from_utf8_lossy(&bytes).to_string());
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn firewall_status() -> CapabilityInfo {
    const SCRIPT: &str = "Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { Write-Output ($_.Name + '=' + $_.Enabled) }";
    match run_readonly_ps(SCRIPT, Duration::from_secs(6)) {
        Some(output) => {
            let lines: Vec<&str> = output.lines().map(str::trim).filter(|l| l.contains('=')).collect();
            let disabled: Vec<&str> = lines.iter().filter(|l| l.ends_with("=False")).copied().collect();
            if lines.is_empty() {
                CapabilityInfo::limited("防火墙状态返回为空，需要管理员权限或当前系统不支持")
            } else if disabled.is_empty() {
                CapabilityInfo { status: CapabilityStatus::Full, reason: Some(format!("全部 {} 个配置文件已启用", lines.len())) }
            } else {
                CapabilityInfo { status: CapabilityStatus::Full, reason: Some(format!("已关闭: {}", disabled.join(", "))) }
            }
        }
        None => CapabilityInfo::limited("需要管理员权限或当前系统不支持读取防火墙状态"),
    }
}

fn defender_status() -> CapabilityInfo {
    const SCRIPT: &str = "$s=Get-Service -Name WinDefend -ErrorAction Stop; Write-Output ('SERVICE=' + $s.Status)";
    match run_readonly_ps(SCRIPT, Duration::from_secs(6)) {
        Some(output) => {
            if output.contains("SERVICE=Running") {
                CapabilityInfo { status: CapabilityStatus::Full, reason: Some("Windows Defender 服务运行中".into()) }
            } else if output.contains("SERVICE=Stopped") {
                CapabilityInfo { status: CapabilityStatus::Full, reason: Some("Windows Defender 服务已停止".into()) }
            } else {
                CapabilityInfo::limited("无法解析 Defender 服务状态")
            }
        }
        None => CapabilityInfo::limited("需要管理员权限或当前系统不支持读取 Defender 状态"),
    }
}

/// 原生 WinTrust 离线签名校验：WTD_REVOKE_NONE 禁止 CRL/OCSP 联网，且不启动任何子进程。
fn wintrust_verify(path: &str) -> Option<SignatureInfo> {
    use windows::{
        core::{GUID, PWSTR},
        Win32::{
            Foundation::{BOOL, HANDLE, HWND},
            Security::{
                Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE},
                WinTrust::{
                    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrustEx,
                    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
                    WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_DATA_UICONTEXT, WINTRUST_FILE_INFO,
                    WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
                    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
                },
            },
        },
    };
    if path.is_empty() || !std::path::Path::new(path).is_file() {
        return None;
    }
    let wide = HSTRING::from(path);
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_wide().as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file_info },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: PWSTR::null(),
        dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(0),
        dwUIContext: WINTRUST_DATA_UICONTEXT(0),
        pSignatureSettings: std::ptr::null_mut(),
    };
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let hr = unsafe { WinVerifyTrustEx(HWND::default(), &mut action, &mut data) };

    let mut signer = None;
    if !data.hWVTStateData.0.is_null() {
        unsafe {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            if !prov.is_null() {
                let sgnr = WTHelperGetProvSignerFromChain(prov, 0, BOOL(0), 0);
                if !sgnr.is_null() && (*sgnr).csCertChain > 0 && !(*sgnr).pasCertChain.is_null() {
                    let cert = (*(*sgnr).pasCertChain).pCert;
                    if !cert.is_null() {
                        let mut buf = [0u16; 512];
                        let len = CertGetNameStringW(
                            cert,
                            CERT_NAME_SIMPLE_DISPLAY_TYPE,
                            0,
                            None,
                            Some(&mut buf),
                        );
                        if len > 1 {
                            let n = (len as usize).min(buf.len()).saturating_sub(1);
                            signer = Some(String::from_utf16_lossy(&buf[..n]));
                        }
                    }
                }
            }
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe { let _ = WinVerifyTrustEx(HWND::default(), &mut action, &mut data); }

    let signed = match hr as u32 {
        0 => Some(true),
        // TRUST_E_NOSIGNATURE 及常见信任链/哈希错误：明确标注为未通过签名校验
        0x800B_0100 | 0x800B_0101 | 0x800B_0109 | 0x800B_010A | 0x800B_010B
        | 0x800B_010C | 0x800B_010D | 0x800B_010E | 0x800B_0110 | 0x800B_0111
        | 0x800B_0112 | 0x800B_0114 => Some(false),
        _ => None,
    };
    Some(SignatureInfo { signed, signer, method: "Windows WinTrust（离线校验）".into() })
}

impl Platform for WindowsPlatform {
    fn identity(&self) -> AppResult<PlatformIdentity> {
        let uptime_secs = unsafe { GetTickCount64() } / 1000;
        let product = registry_value(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName");
        let display = registry_value(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion");
        let build = registry_value(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild");
        let ubr = registry_value(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR");
        let os_build = match (build, ubr) {
            (Some(b), Some(u)) if !u.is_empty() => format!("{}.{}", b, u),
            (Some(b), _) => b,
            _ => "未知".into(),
        };
        Ok(PlatformIdentity {
            os_name: product.unwrap_or_else(|| "Windows".into()),
            os_version: display.unwrap_or_else(|| "未知版本".into()),
            os_build,
            arch: std::env::consts::ARCH.to_string(),
            hostname: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "UNKNOWN".into()),
            username: std::env::var("USERNAME").unwrap_or_else(|_| "UNKNOWN".into()),
            uptime_secs,
            boot_time: boot_time_string(uptime_secs),
            is_admin: is_elevated(),
        })
    }

    fn security_status(&self) -> SecurityStatus {
        SecurityStatus { firewall_enabled: firewall_status(), defender_enabled: defender_status() }
    }

    fn verify_signature(&self, path: &str) -> Option<SignatureInfo> {
        wintrust_verify(path)
    }

    fn elevate(&self) -> AppResult<String> {
        if is_elevated() {
            return Ok("当前进程已具备管理员权限".into());
        }
        let exe = std::env::current_exe()?.to_string_lossy().to_string();
        let exe_w = HSTRING::from(&exe);
        let result = unsafe { ShellExecuteW(None, w!("runas"), PCWSTR(exe_w.as_wide().as_ptr()), None, None, SW_SHOWNORMAL) };
        if result.0 as usize > 32 {
            Ok("已发起 UAC 提权请求，请在弹窗中确认；提权后将启动新的管理员实例".into())
        } else {
            Ok("未获得管理员权限（可能被用户取消或组策略禁止）".into())
        }
    }
}
