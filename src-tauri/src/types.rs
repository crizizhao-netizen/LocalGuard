use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CapabilityStatus {
    Full,
    Limited,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityInfo {
    pub status: CapabilityStatus,
    pub reason: Option<String>,
}

impl CapabilityInfo {
    #[allow(dead_code)]
    pub fn full() -> Self {
        Self { status: CapabilityStatus::Full, reason: None }
    }
    pub fn limited(reason: impl Into<String>) -> Self {
        Self { status: CapabilityStatus::Limited, reason: Some(reason.into()) }
    }
    pub fn unsupported(reason: impl Into<String>) -> Self {
        Self { status: CapabilityStatus::Unsupported, reason: Some(reason.into()) }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Normal,
    Warning,
    Danger,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    pub arch: String,
    pub hostname: String,
    pub username: String,
    pub uptime_secs: u64,
    pub boot_time: String,
    pub is_admin: bool,
    pub firewall_enabled: CapabilityInfo,
    pub defender_enabled: CapabilityInfo,
    pub collected_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuInfo {
    pub total_pct: f32,
    pub core_pcts: Vec<f32>,
    pub freq_mhz: Option<u32>,
    pub temperature_c: CapabilityInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryInfo {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskInfo {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub read_bytes_per_sec: u64,
    pub write_bytes_per_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInfo {
    pub rx_bytes_per_sec: u64,
    pub tx_bytes_per_sec: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceSnapshot {
    pub collected_at: String,
    pub cpu: CpuInfo,
    pub memory: MemoryInfo,
    pub disk: DiskInfo,
    pub network: NetworkInfo,
    pub gpu: CapabilityInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub path: Option<String>,
    pub cmdline: Option<String>,
    pub cpu_pct: f32,
    pub mem_bytes: u64,
    pub disk_read_bytes_per_sec: u64,
    pub disk_write_bytes_per_sec: u64,
    pub run_time_secs: u64,
    pub signed: Option<bool>,
    pub signer: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreDeduction {
    pub id: String,
    pub label: String,
    pub deduction: f32,
    pub max_deduction: f32,
    pub level: RiskLevel,
    pub evidence: String,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyCard {
    pub id: String,
    pub level: RiskLevel,
    pub title: String,
    pub evidence: String,
    pub advice: String,
    pub metric: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthScore {
    pub total: f32,
    pub performance: f32,
    pub privacy: f32,
    pub deductions: Vec<ScoreDeduction>,
    pub anomaly_cards: Vec<AnomalyCard>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricPoint {
    pub ts: String,
    pub cpu_pct: f32,
    pub mem_pct: f32,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SampleStatus {
    pub interval_secs: u64,
    pub last_sample_at: Option<String>,
    pub sample_count: u64,
    pub collector_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardData {
    pub system: SystemInfo,
    pub resources: ResourceSnapshot,
    pub health: HealthScore,
    pub top_processes: Vec<ProcessInfo>,
    pub sample_status: SampleStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryResponse {
    pub range: String,
    pub bucket_secs: u64,
    pub points: Vec<MetricPoint>,
    pub peak_cpu_pct: Option<f32>,
    pub peak_net_tx_bps: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessListResponse {
    pub processes: Vec<ProcessInfo>,
    pub total: usize,
    pub collected_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub signed: Option<bool>,
    pub signer: Option<String>,
    pub method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsInfo {
    pub data_dir: String,
    pub effective_data_dir: String,
    pub bootstrap_data_dir: Option<String>,
    pub env_override: bool,
    pub db_size_bytes: u64,
    pub geoip_path: Option<String>,
    pub remote_rules_path: String,
    pub interval_secs: u64,
    pub retention_days: u64,
    pub is_admin: bool,
    pub close_to_tray: bool,
    pub desktop_notifications: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AddrKind {
    Loopback,
    Private,
    LinkLocal,
    CarrierGradeNat,
    Public,
    Unspecified,
    Multicast,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoIpStatus {
    pub status: CapabilityStatus,
    pub reason: Option<String>,
    pub source: Option<String>,
    pub database_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhitelistItem {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub note: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionItem {
    pub pid: u32,
    pub process_name: String,
    pub process_path: Option<String>,
    pub signed: Option<bool>,
    pub signer: Option<String>,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub protocol: String,
    pub state: String,
    pub addr_kind: AddrKind,
    pub geo_country: Option<String>,
    pub observed_duration_secs: Option<u64>,
    pub bytes_sent: Option<u64>,
    pub bytes_recv: Option<u64>,
    pub whitelisted: bool,
    pub risk: RiskLevel,
    pub confidence: Confidence,
    pub evidence: String,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkProcessSummary {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub signed: Option<bool>,
    pub signer: Option<String>,
    pub connection_count: usize,
    pub public_ip_count: usize,
    pub unusual_port_count: usize,
    pub high_churn: bool,
    pub whitelisted: bool,
    pub risk: RiskLevel,
    pub confidence: Confidence,
    pub evidence: String,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub collected_at: String,
    pub connections: Vec<ConnectionItem>,
    pub processes: Vec<NetworkProcessSummary>,
    pub geoip: GeoIpStatus,
    pub enum_capability: CapabilityInfo,
    pub bytes_capability: CapabilityInfo,
    pub duration_capability: CapabilityInfo,
    pub whitelist: Vec<WhitelistItem>,
    pub total_connections: usize,
    pub public_connections: usize,
    pub listening_count: usize,
    pub unusual_port_count: usize,
    pub alerts_generated: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertItem {
    pub id: i64,
    pub ts: String,
    pub ts_epoch: i64,
    pub rule_id: String,
    pub level: RiskLevel,
    pub confidence: Confidence,
    pub title: String,
    pub evidence: String,
    pub advice: String,
    pub source: String,
    pub acknowledged: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertsResponse {
    pub alerts: Vec<AlertItem>,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportResponse {
    pub filename: String,
    pub format: String,
    pub content: String,
    pub rows: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteSession {
    pub session_id: u32,
    pub state: String,
    pub protocol: String,
    pub username: Option<String>,
    pub client_name: Option<String>,
    pub is_remote: bool,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteToolMatch {
    pub rule_id: String,
    pub name: String,
    pub category: String,
    pub confidence: Confidence,
    pub matched_kind: String,
    pub matched_name: String,
    pub path: Option<String>,
    pub evidence: String,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceUsage {
    pub webcam_active: Vec<String>,
    pub webcam_recent: Vec<String>,
    pub microphone_active: Vec<String>,
    pub microphone_recent: Vec<String>,
    pub consent_capability: CapabilityInfo,
    pub screen_capture_capability: CapabilityInfo,
    pub screen_capture_note: String,
    pub observed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenPort {
    pub pid: u32,
    pub process_name: String,
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub exposure: String,
    pub state: String,
    pub risk: RiskLevel,
    pub confidence: Confidence,
    pub evidence: String,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedFolder {
    pub name: String,
    pub path: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub ts: String,
    pub event_id: u32,
    pub title: String,
    pub level: RiskLevel,
    pub account: Option<String>,
    pub logon_type: Option<String>,
    pub source_ip: Option<String>,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeuristicRisk {
    pub id: String,
    pub title: String,
    pub confidence: Confidence,
    pub evidence: String,
    pub advice: String,
    pub level: RiskLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacySnapshot {
    pub collected_at: String,
    pub remote_sessions: Vec<RemoteSession>,
    pub remote_sessions_capability: CapabilityInfo,
    pub remote_services: Vec<RemoteToolMatch>,
    pub remote_tools: Vec<RemoteToolMatch>,
    pub remote_rules_status: CapabilityInfo,
    pub devices: DeviceUsage,
    pub open_ports: Vec<OpenPort>,
    pub shares: Vec<SharedFolder>,
    pub shares_capability: CapabilityInfo,
    pub events: Vec<SecurityEvent>,
    pub events_capability: CapabilityInfo,
    pub heuristics: Vec<HeuristicRisk>,
    pub alerts_generated: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataDirChangeResult {
    pub effective_data_dir: String,
    pub pending_data_dir: String,
    pub restart_required: bool,
    pub migrated: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesReloadResult {
    pub rules_count: usize,
    pub source: String,
    pub is_builtin: bool,
}

// ===== 阶段 3：高危确认令牌 =====

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfirmToken {
    pub token: String,
    pub action: String,
    pub target: String,
    pub expires_at: i64,
    pub impact: String,
    pub rollback: String,
}

// ===== 阶段 3：数据维护 =====

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupCategory {
    pub id: String,
    pub label: String,
    pub root: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub capability: CapabilityInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupFile {
    pub path: String,
    pub size_bytes: u64,
    pub category: String,
    pub modified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupPreview {
    pub collected_at: String,
    pub categories: Vec<CleanupCategory>,
    pub files: Vec<CleanupFile>,
    pub total_files: usize,
    pub total_bytes: u64,
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupResult {
    pub removed_files: usize,
    pub freed_bytes: u64,
    pub skipped: Vec<String>,
    pub audit_detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupArchive {
    pub filename: String,
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub entries: usize,
    pub created_at: String,
    pub included_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupVerifyResult {
    pub valid: bool,
    pub path: String,
    pub archive_sha256: String,
    pub expected_sha256: Option<String>,
    pub entries: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRestoreResult {
    pub restored_files: Vec<String>,
    pub safety_copy: Option<String>,
    pub restart_required: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashResult {
    pub path: String,
    pub sha256: String,
    pub expected: Option<String>,
    pub matched: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFileItem {
    pub path: String,
    pub size_bytes: u64,
    pub modified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub sha256: String,
    pub size_bytes: u64,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileScanResult {
    pub root: String,
    pub scanned_files: usize,
    pub min_large_bytes: u64,
    pub large_files: Vec<LargeFileItem>,
    pub duplicate_groups: Vec<DuplicateGroup>,
    pub capability: CapabilityInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartDisk {
    pub name: String,
    pub health: String,
    pub media_type: Option<String>,
    pub size_bytes: Option<u64>,
    pub temperature_c: Option<f32>,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartStatus {
    pub collected_at: String,
    pub capability: CapabilityInfo,
    pub disks: Vec<SmartDisk>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintenanceCounts {
    pub metric_samples: usize,
    pub process_snapshots: usize,
    pub connections: usize,
    pub alerts: usize,
    pub audit_log: usize,
    pub maintenance_records: usize,
}

// ===== 阶段 3：启动项与基线 =====

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupItem {
    pub id: String,
    pub source: String,
    pub location: String,
    pub name: String,
    pub command: String,
    pub path: Option<String>,
    pub signed: Option<bool>,
    pub signer: Option<String>,
    pub enabled: bool,
    pub risk: RiskLevel,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledTaskInfo {
    pub name: String,
    pub task_path: String,
    pub state: String,
    pub author: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub status: String,
    pub start_type: String,
    pub path: Option<String>,
    pub exe_path: Option<String>,
    pub signed: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupSnapshot {
    pub collected_at: String,
    pub items: Vec<StartupItem>,
    pub scheduled_tasks: Vec<ScheduledTaskInfo>,
    pub services: Vec<ServiceEntry>,
    pub registry_capability: CapabilityInfo,
    pub startup_folder_capability: CapabilityInfo,
    pub tasks_capability: CapabilityInfo,
    pub services_capability: CapabilityInfo,
    pub signature_capability: CapabilityInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureTarget {
    pub kind: String,
    pub id: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureResult {
    pub kind: String,
    pub id: String,
    pub signed: Option<bool>,
    pub signer: Option<String>,
    pub method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub id: i64,
    pub label: String,
    pub created_at: String,
    pub sha256: String,
    pub item_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineDiffItem {
    pub category: String,
    pub key: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub signed: Option<bool>,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineDiff {
    pub baseline_id: i64,
    pub baseline_label: String,
    pub created_at: String,
    pub added: Vec<BaselineDiffItem>,
    pub removed: Vec<BaselineDiffItem>,
    pub changed: Vec<BaselineDiffItem>,
    pub unsigned_added: Vec<BaselineDiffItem>,
}

// ===== 阶段 3：告警规则与审计 =====

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub threshold: f64,
    pub duration_secs: i64,
    pub cooldown_secs: i64,
    pub level: RiskLevel,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRuleUpdate {
    pub id: String,
    pub enabled: Option<bool>,
    pub threshold: Option<f64>,
    pub duration_secs: Option<i64>,
    pub cooldown_secs: Option<i64>,
    pub level: Option<RiskLevel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRuleUpdateResult {
    pub rules: Vec<AlertRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogItem {
    pub id: i64,
    pub ts: String,
    pub action: String,
    pub target: String,
    pub operator: String,
    pub result: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogResponse {
    pub items: Vec<AuditLogItem>,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallBlockRule {
    pub name: String,
    pub program: Option<String>,
    pub action: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallBlocksResponse {
    pub rules: Vec<FirewallBlockRule>,
    pub capability: CapabilityInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraySettingsInfo {
    pub close_to_tray: bool,
    pub desktop_notifications: bool,
    pub sampling_paused: bool,
    pub tray_capability: CapabilityInfo,
}
