use std::{collections::HashMap, path::PathBuf, sync::atomic::{AtomicBool, AtomicU64}, time::Instant};

use parking_lot::Mutex;
use rusqlite::Connection;

use crate::{
    collector::{network::{GeoIpDb, NetworkCollector}, Collector},
    config::BootstrapConfig,
    platform::{PlatformIdentity, SecurityStatus},
    security::remote::RemoteRuleSet,
    types::{NetworkSnapshot, SampleStatus, SignatureInfo},
};

pub const DEFAULT_INTERVAL_SECS: u64 = 2;
pub const DEFAULT_RETENTION_DAYS: u64 = 30;

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub interval_secs: u64,
    pub retention_days: u64,
}

pub struct AppState {
    pub db: Mutex<Connection>,
    pub collector: Collector,
    pub platform: &'static dyn crate::platform::Platform,
    pub interval_secs: AtomicU64,
    pub sample_status: Mutex<SampleStatus>,
    pub signatures: Mutex<HashMap<String, SignatureInfo>>,
    pub security_cache: Mutex<Option<SecurityStatus>>,
    pub system_cache: Mutex<Option<PlatformIdentity>>,
    pub last_process_persist: Mutex<Instant>,
    pub last_connections_persist: Mutex<Instant>,
    pub data_dir: PathBuf,
    pub bootstrap: Mutex<BootstrapConfig>,
    pub geoip: Mutex<GeoIpDb>,
    pub network_collector: Mutex<NetworkCollector>,
    pub remote_rules: Mutex<RemoteRuleSet>,
    pub last_network_snapshot: Mutex<Option<NetworkSnapshot>>,
    pub sampling_paused: AtomicBool,
    pub last_resources: Mutex<Option<crate::types::ResourceSnapshot>>,
}

impl AppState {
    pub fn new(db: Connection, data_dir: PathBuf, config: RuntimeConfig, bootstrap: BootstrapConfig) -> Self {
        let geoip = GeoIpDb::load(bootstrap.geoip_path.as_deref());
        let remote_rules = RemoteRuleSet::load();
        Self {
            db: Mutex::new(db),
            collector: Collector::new(),
            platform: crate::platform::current(),
            interval_secs: AtomicU64::new(config.interval_secs),
            sample_status: Mutex::new(SampleStatus {
                interval_secs: config.interval_secs,
                last_sample_at: None,
                sample_count: 0,
                collector_error: None,
            }),
            signatures: Mutex::new(HashMap::new()),
            security_cache: Mutex::new(None),
            system_cache: Mutex::new(None),
            last_process_persist: Mutex::new(Instant::now() - std::time::Duration::from_secs(60)),
            last_connections_persist: Mutex::new(Instant::now() - std::time::Duration::from_secs(60)),
            data_dir,
            bootstrap: Mutex::new(bootstrap),
            geoip: Mutex::new(geoip),
            network_collector: Mutex::new(NetworkCollector::default()),
            remote_rules: Mutex::new(remote_rules),
            last_network_snapshot: Mutex::new(None),
            sampling_paused: AtomicBool::new(false),
            last_resources: Mutex::new(None),
        }
    }
}

pub fn resolve_data_dir() -> PathBuf {
    crate::config::resolve_data_dir()
}

pub fn load_config(data_dir: &PathBuf) -> RuntimeConfig {
    let mut config = RuntimeConfig { interval_secs: DEFAULT_INTERVAL_SECS, retention_days: DEFAULT_RETENTION_DAYS };
    let db_path = data_dir.join(crate::config::DB_FILE);
    if !db_path.exists() {
        return config;
    }
    if let Ok(conn) = Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) {
        if let Ok(v) = conn.query_row("SELECT value_json FROM app_settings WHERE key = 'interval_secs'", [], |r| r.get::<_, String>(0)) {
            if let Ok(n) = v.parse::<u64>() {
                config.interval_secs = n.clamp(1, 60);
            }
        }
        if let Ok(v) = conn.query_row("SELECT value_json FROM app_settings WHERE key = 'retention_days'", [], |r| r.get::<_, String>(0)) {
            if let Ok(n) = v.parse::<u64>() {
                config.retention_days = n.clamp(1, 3650);
            }
        }
    }
    config
}
