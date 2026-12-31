use crate::{
    error::AppResult,
    platform::{boot_time_string, Platform, PlatformIdentity, SecurityStatus},
    types::{CapabilityInfo, SignatureInfo},
};

pub struct GenericPlatform;

impl Platform for GenericPlatform {
    fn identity(&self) -> AppResult<PlatformIdentity> {
        let uptime_secs = std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
            .map(|v| v as u64)
            .unwrap_or(0);
        Ok(PlatformIdentity {
            os_name: std::env::consts::OS.to_string(),
            os_version: "尚未实现原生采集层".into(),
            os_build: "未知".into(),
            arch: std::env::consts::ARCH.to_string(),
            hostname: std::env::var("HOSTNAME").unwrap_or_else(|_| "UNKNOWN".into()),
            username: std::env::var("USER").unwrap_or_else(|_| "UNKNOWN".into()),
            uptime_secs,
            boot_time: boot_time_string(uptime_secs),
            is_admin: std::process::Command::new("id")
                .arg("-u")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim() == "0")
                .unwrap_or(false),
        })
    }

    fn security_status(&self) -> SecurityStatus {
        SecurityStatus {
            firewall_enabled: CapabilityInfo::unsupported("当前系统不支持该检测项（仅 Windows 已实现）"),
            defender_enabled: CapabilityInfo::unsupported("当前系统不支持该检测项（仅 Windows 已实现）"),
        }
    }

    fn verify_signature(&self, _path: &str) -> Option<SignatureInfo> {
        None
    }

    fn elevate(&self) -> AppResult<String> {
        Ok("当前系统不支持自动提权，请以管理员身份手动启动".into())
    }
}
