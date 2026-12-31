use chrono::Utc;

use crate::types::{CapabilityInfo, CapabilityStatus, DeviceUsage};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentEntry {
    pub key: String,
    pub last_used_start: Option<String>,
    pub last_used_stop: Option<String>,
    pub value: Option<String>,
    pub active: bool,
}

/// 纯解析函数：LastUsedTimeStop == 0 表示 Windows 记录的“正在调用”状态。
pub fn parse_consent_entry(
    key: String,
    last_used_start: Option<u64>,
    last_used_stop: Option<u64>,
    value: Option<String>,
) -> ConsentEntry {
    let active = last_used_stop == Some(0);
    ConsentEntry {
        key,
        last_used_start: last_used_start.and_then(crate::security::filetime_to_iso),
        last_used_stop: last_used_stop.and_then(crate::security::filetime_to_iso),
        value,
        active,
    }
}

#[cfg(windows)]
fn read_reg_values(
    key: windows::Win32::System::Registry::HKEY,
) -> (Option<u64>, Option<u64>, Option<String>) {
    use windows::{core::PCWSTR, Win32::System::Registry::{RegQueryValueExW, REG_DWORD, REG_QWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE}};
    fn query_u64(key: windows::Win32::System::Registry::HKEY, name: &str, expect: REG_VALUE_TYPE) -> Option<u64> {
        use windows::core::HSTRING;
        let w = HSTRING::from(name);
        let mut buf = [0u8; 8];
        let mut len = buf.len() as u32;
        let mut kind = REG_VALUE_TYPE::default();
        let rc = unsafe {
            RegQueryValueExW(key, PCWSTR(w.as_wide().as_ptr()), None, Some(&mut kind), Some(buf.as_mut_ptr()), Some(&mut len))
        };
        if rc.is_err() || kind != expect { return None; }
        if expect == REG_DWORD && len >= 4 {
            Some(u32::from_ne_bytes(buf[..4].try_into().ok()?) as u64)
        } else if expect == REG_QWORD && len >= 8 {
            Some(u64::from_ne_bytes(buf[..8].try_into().ok()?))
        } else {
            None
        }
    }
    fn query_str(key: windows::Win32::System::Registry::HKEY, name: &str) -> Option<String> {
        use windows::core::HSTRING;
        let w = HSTRING::from(name);
        let mut buf = [0u8; 512];
        let mut len = buf.len() as u32;
        let mut kind = REG_VALUE_TYPE::default();
        let rc = unsafe {
            RegQueryValueExW(key, PCWSTR(w.as_wide().as_ptr()), None, Some(&mut kind), Some(buf.as_mut_ptr()), Some(&mut len))
        };
        if rc.is_err() || !matches!(kind, REG_SZ | REG_EXPAND_SZ) { return None; }
        let units: Vec<u16> = buf[..(len as usize).min(buf.len())]
            .chunks_exact(2)
            .map(|c| u16::from_ne_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units).trim_end_matches('\0').to_string())
    }
    (
        query_u64(key, "LastUsedTimeStart", REG_QWORD),
        query_u64(key, "LastUsedTimeStop", REG_QWORD),
        query_str(key, "Value"),
    )
}

#[cfg(windows)]
fn enumerate_subkeys(key: windows::Win32::System::Registry::HKEY) -> Vec<String> {
    use windows::Win32::System::Registry::RegEnumKeyExW;
    let mut out = Vec::new();
    for index in 0..512u32 {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(key, index, windows::core::PWSTR(buf.as_mut_ptr()), &mut len, None,
                windows::core::PWSTR::null(), None, None)
        };
        if rc != windows::Win32::Foundation::WIN32_ERROR(0) {
            break;
        }
        out.push(String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]));
    }
    out
}

#[cfg(windows)]
fn read_consent_root(
    root: windows::Win32::System::Registry::HKEY,
    root_label: &str,
    capability: &str,
) -> (Vec<ConsentEntry>, bool) {
    use windows::{core::{HSTRING, PCWSTR}, Win32::System::Registry::{RegCloseKey, RegOpenKeyExW, KEY_READ}};
    let path = format!(r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{capability}");
    let wide = HSTRING::from(path.as_str());
    let mut key = unsafe { std::mem::zeroed() };
    if unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_wide().as_ptr()), 0, KEY_READ, &mut key) }.is_err() {
        return (vec![], false);
    }
    let mut entries = Vec::new();
    let (start, stop, value) = read_reg_values(key);
    if start.is_some() || stop.is_some() || value.is_some() {
        entries.push(parse_consent_entry(format!("{root_label}\\{capability}"), start, stop, value));
    }
    for sub in enumerate_subkeys(key) {
        let sub_path = format!("{path}\\{sub}");
        let sub_wide = HSTRING::from(sub_path.as_str());
        let mut sub_key = unsafe { std::mem::zeroed() };
        if unsafe { RegOpenKeyExW(root, PCWSTR(sub_wide.as_wide().as_ptr()), 0, KEY_READ, &mut sub_key) }.is_ok() {
            let (s, e, v) = read_reg_values(sub_key);
            if s.is_some() || e.is_some() || v.is_some() {
                entries.push(parse_consent_entry(format!("{root_label}\\{capability}\\{sub}"), s, e, v));
            }
            unsafe { let _ = RegCloseKey(sub_key); }
        }
    }
    unsafe { let _ = RegCloseKey(key); }
    (entries, true)
}

#[cfg(windows)]
fn collect_consent(capability: &str) -> (Vec<ConsentEntry>, bool) {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    let (a, ok_a) = read_consent_root(HKEY_CURRENT_USER, "HKCU", capability);
    let (b, ok_b) = read_consent_root(HKEY_LOCAL_MACHINE, "HKLM", capability);
    let mut all = a;
    all.extend(b);
    (all, ok_a || ok_b)
}

#[cfg(not(windows))]
fn collect_consent(_capability: &str) -> (Vec<ConsentEntry>, bool) {
    (vec![], false)
}

fn display_name(entry: &ConsentEntry) -> String {
    // NonPackaged 子键名通常为可执行文件路径，其余为打包应用包名
    entry.key.rsplit('\\').next().unwrap_or(&entry.key).to_string()
}

pub fn collect() -> DeviceUsage {
    let (webcam, cam_ok) = collect_consent("webcam");
    let (mic, mic_ok) = collect_consent("microphone");

    let webcam_active: Vec<String> = webcam.iter().filter(|e| e.active).map(display_name).collect();
    let webcam_recent: Vec<String> = webcam.iter().filter(|e| !e.active && e.last_used_stop.is_some())
        .map(|e| format!("{}（最近使用 {})", display_name(e), e.last_used_stop.as_deref().unwrap_or("—")))
        .take(8).collect();
    let microphone_active: Vec<String> = mic.iter().filter(|e| e.active).map(display_name).collect();
    let microphone_recent: Vec<String> = mic.iter().filter(|e| !e.active && e.last_used_stop.is_some())
        .map(|e| format!("{}（最近使用 {})", display_name(e), e.last_used_stop.as_deref().unwrap_or("—")))
        .take(8).collect();

    let consent_capability = if cam_ok || mic_ok {
        CapabilityInfo::full()
    } else {
        CapabilityInfo::limited("需要管理员权限或当前系统不支持读取 ConsentStore 摄像头/麦克风调用记录")
    };
    let note = "Windows 未提供统一接口精确判定屏幕录制/共享状态；仅能基于本地规则文件中的已知录屏进程特征做提示，不能证明是否正在录制。".to_string();

    DeviceUsage {
        webcam_active,
        webcam_recent,
        microphone_active,
        microphone_recent,
        consent_capability,
        screen_capture_capability: CapabilityInfo {
            status: CapabilityStatus::Limited,
            reason: Some(note.clone()),
        },
        screen_capture_note: note,
        observed_at: Utc::now().to_rfc3339(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_active_and_recent_consent_entries() {
        // FILETIME 对应 2024-01-01T00:00:00Z = 133485408000000000
        let active = parse_consent_entry("HKCU\\webcam\\app.exe".into(), Some(133485408000000000), Some(0), Some("Allow".into()));
        assert!(active.active);
        assert_eq!(active.value.as_deref(), Some("Allow"));
        assert!(active.last_used_start.as_ref().unwrap().starts_with("2024-01-01"));

        let recent = parse_consent_entry("HKCU\\webcam\\old.exe".into(), Some(133485408000000000), Some(133485414000000000), None);
        assert!(!recent.active);
        assert!(recent.last_used_stop.is_some());

        let unknown = parse_consent_entry("HKCU\\microphone\\x".into(), None, None, None);
        assert!(!unknown.active);
    }
}
