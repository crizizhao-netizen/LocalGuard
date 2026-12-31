use crate::{
    error::AppResult,
    types::{CapabilityInfo, SignatureInfo},
};
use chrono::{DateTime, Local};

pub mod signature_cache;
#[cfg(windows)]
pub mod windows;
#[cfg(not(windows))]
pub mod other;

#[derive(Debug, Clone)]
pub struct PlatformIdentity {
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    pub arch: String,
    pub hostname: String,
    pub username: String,
    pub uptime_secs: u64,
    pub boot_time: String,
    pub is_admin: bool,
}

#[derive(Debug, Clone)]
pub struct SecurityStatus {
    pub firewall_enabled: CapabilityInfo,
    pub defender_enabled: CapabilityInfo,
}

pub trait Platform: Send + Sync {
    fn identity(&self) -> AppResult<PlatformIdentity>;
    fn security_status(&self) -> SecurityStatus;
    fn verify_signature(&self, path: &str) -> Option<SignatureInfo>;
    fn elevate(&self) -> AppResult<String>;
}

pub fn current() -> &'static dyn Platform {
    static INSTANCE: once_cell::sync::Lazy<Box<dyn Platform>> = once_cell::sync::Lazy::new(|| {
        #[cfg(windows)]
        {
            Box::new(windows::WindowsPlatform)
        }
        #[cfg(not(windows))]
        {
            Box::new(other::GenericPlatform)
        }
    });
    INSTANCE.as_ref()
}

pub fn boot_time_string(uptime_secs: u64) -> String {
    let now: DateTime<Local> = Local::now();
    let boot = now - chrono::Duration::seconds(uptime_secs as i64);
    boot.to_rfc3339()
}
