export type CapabilityStatus = 'full' | 'limited' | 'unsupported';
export type RiskLevel = 'normal' | 'warning' | 'danger';

export interface CapabilityInfo {
  status: CapabilityStatus;
  reason: string | null;
}

export interface SystemInfo {
  os_name: string;
  os_version: string;
  os_build: string;
  arch: string;
  hostname: string;
  username: string;
  uptime_secs: number;
  boot_time: string;
  is_admin: boolean;
  firewall_enabled: CapabilityInfo;
  defender_enabled: CapabilityInfo;
  collected_at: string;
}

export interface ResourceSnapshot {
  collected_at: string;
  cpu: {
    total_pct: number;
    core_pcts: number[];
    freq_mhz: number | null;
    temperature_c: CapabilityInfo;
  };
  memory: {
    total_bytes: number;
    used_bytes: number;
    available_bytes: number;
    swap_total_bytes: number;
    swap_used_bytes: number;
  };
  disk: {
    total_bytes: number;
    used_bytes: number;
    read_bytes_per_sec: number;
    write_bytes_per_sec: number;
  };
  network: {
    rx_bytes_per_sec: number;
    tx_bytes_per_sec: number;
    total_rx_bytes: number;
    total_tx_bytes: number;
  };
  gpu: CapabilityInfo;
}

export interface ProcessInfo {
  pid: number;
  parent_pid: number | null;
  name: string;
  path: string | null;
  cmdline: string | null;
  cpu_pct: number;
  mem_bytes: number;
  disk_read_bytes_per_sec: number;
  disk_write_bytes_per_sec: number;
  run_time_secs: number;
  signed: boolean | null;
  signer: string | null;
  status: string;
}

export interface ScoreDeduction {
  id: string;
  label: string;
  deduction: number;
  max_deduction: number;
  level: RiskLevel;
  evidence: string;
  advice: string;
}

export interface AnomalyCard {
  id: string;
  level: RiskLevel;
  title: string;
  evidence: string;
  advice: string;
  metric?: string;
}

export interface HealthScore {
  total: number;
  performance: number;
  privacy: number;
  deductions: ScoreDeduction[];
  anomaly_cards: AnomalyCard[];
}

export interface MetricPoint {
  ts: string;
  cpu_pct: number;
  mem_pct: number;
  disk_read_bps: number;
  disk_write_bps: number;
  net_rx_bps: number;
  net_tx_bps: number;
}

export interface SampleStatus {
  interval_secs: number;
  last_sample_at: string | null;
  sample_count: number;
  collector_error: string | null;
}

export interface DashboardData {
  system: SystemInfo;
  resources: ResourceSnapshot;
  health: HealthScore;
  top_processes: ProcessInfo[];
  sample_status: SampleStatus;
}

export interface HistoryResponse {
  range: '1h' | '24h' | '7d';
  bucket_secs: number;
  points: MetricPoint[];
  peak_cpu_pct: number | null;
  peak_net_tx_bps: number | null;
}

export interface ProcessListResponse {
  processes: ProcessInfo[];
  total: number;
  collected_at: string;
}

export interface SignatureInfo {
  signed: boolean | null;
  signer: string | null;
  method: string;
}

export type Confidence = 'high' | 'medium' | 'low';
export type AddrKind = 'loopback' | 'private' | 'linklocal' | 'carriergradenat' | 'public' | 'unspecified' | 'multicast';

export interface SettingsInfo {
  data_dir: string;
  effective_data_dir: string;
  bootstrap_data_dir: string | null;
  env_override: boolean;
  db_size_bytes: number;
  geoip_path: string | null;
  remote_rules_path: string;
  interval_secs: number;
  retention_days: number;
  is_admin: boolean;
  close_to_tray: boolean;
  desktop_notifications: boolean;
}

export interface GeoIpStatus {
  status: CapabilityStatus;
  reason: string | null;
  source: string | null;
  database_type: string;
}

export interface WhitelistItem {
  id: number;
  kind: string;
  value: string;
  note: string | null;
  created_at: string;
}

export interface ConnectionItem {
  pid: number;
  process_name: string;
  process_path: string | null;
  signed: boolean | null;
  signer: string | null;
  local_addr: string;
  local_port: number;
  remote_addr: string;
  remote_port: number;
  protocol: string;
  state: string;
  addr_kind: AddrKind;
  geo_country: string | null;
  observed_duration_secs: number | null;
  bytes_sent: number | null;
  bytes_recv: number | null;
  whitelisted: boolean;
  risk: RiskLevel;
  confidence: Confidence;
  evidence: string;
  advice: string;
}

export interface NetworkProcessSummary {
  pid: number;
  name: string;
  path: string | null;
  signed: boolean | null;
  signer: string | null;
  connection_count: number;
  public_ip_count: number;
  unusual_port_count: number;
  high_churn: boolean;
  whitelisted: boolean;
  risk: RiskLevel;
  confidence: Confidence;
  evidence: string;
  advice: string;
}

export interface NetworkSnapshot {
  collected_at: string;
  connections: ConnectionItem[];
  processes: NetworkProcessSummary[];
  geoip: GeoIpStatus;
  enum_capability: CapabilityInfo;
  bytes_capability: CapabilityInfo;
  duration_capability: CapabilityInfo;
  whitelist: WhitelistItem[];
  total_connections: number;
  public_connections: number;
  listening_count: number;
  unusual_port_count: number;
  alerts_generated: number;
}

export interface AlertItem {
  id: number;
  ts: string;
  ts_epoch: number;
  rule_id: string;
  level: RiskLevel;
  confidence: Confidence;
  title: string;
  evidence: string;
  advice: string;
  source: string;
  acknowledged: boolean;
}

export interface AlertsResponse {
  alerts: AlertItem[];
  total: number;
}

export interface ExportResponse {
  filename: string;
  format: string;
  content: string;
  rows: number;
}

export interface RemoteSession {
  session_id: number;
  state: string;
  protocol: string;
  username: string | null;
  client_name: string | null;
  is_remote: boolean;
  evidence: string;
}

export interface RemoteToolMatch {
  rule_id: string;
  name: string;
  category: string;
  confidence: Confidence;
  matched_kind: string;
  matched_name: string;
  path: string | null;
  evidence: string;
  advice: string;
}

export interface DeviceUsage {
  webcam_active: string[];
  webcam_recent: string[];
  microphone_active: string[];
  microphone_recent: string[];
  consent_capability: CapabilityInfo;
  screen_capture_capability: CapabilityInfo;
  screen_capture_note: string;
  observed_at: string;
}

export interface OpenPort {
  pid: number;
  process_name: string;
  protocol: string;
  local_addr: string;
  local_port: number;
  exposure: string;
  state: string;
  risk: RiskLevel;
  confidence: Confidence;
  evidence: string;
  advice: string;
}

export interface SharedFolder {
  name: string;
  path: string;
  description: string | null;
}

export interface SecurityEvent {
  ts: string;
  event_id: number;
  title: string;
  level: RiskLevel;
  account: string | null;
  logon_type: string | null;
  source_ip: string | null;
  evidence: string;
}

export interface HeuristicRisk {
  id: string;
  title: string;
  confidence: Confidence;
  evidence: string;
  advice: string;
  level: RiskLevel;
}

export interface PrivacySnapshot {
  collected_at: string;
  remote_sessions: RemoteSession[];
  remote_sessions_capability: CapabilityInfo;
  remote_services: RemoteToolMatch[];
  remote_tools: RemoteToolMatch[];
  remote_rules_status: CapabilityInfo;
  devices: DeviceUsage;
  open_ports: OpenPort[];
  shares: SharedFolder[];
  shares_capability: CapabilityInfo;
  events: SecurityEvent[];
  events_capability: CapabilityInfo;
  heuristics: HeuristicRisk[];
  alerts_generated: number;
}

export interface DataDirChangeResult {
  effective_data_dir: string;
  pending_data_dir: string;
  restart_required: boolean;
  migrated: boolean;
  message: string;
}

export interface RulesReloadResult {
  rules_count: number;
  source: string;
  is_builtin: boolean;
}

// ===== 阶段 3 =====

export interface ConfirmToken {
  token: string;
  action: string;
  target: string;
  expires_at: number;
  impact: string;
  rollback: string;
}

export interface CleanupCategory {
  id: string;
  label: string;
  root: string;
  file_count: number;
  total_bytes: number;
  capability: CapabilityInfo;
}

export interface CleanupFile {
  path: string;
  size_bytes: number;
  category: string;
  modified: string;
}

export interface CleanupPreview {
  collected_at: string;
  categories: CleanupCategory[];
  files: CleanupFile[];
  total_files: number;
  total_bytes: number;
  skipped: string[];
}

export interface CleanupResult {
  removed_files: number;
  freed_bytes: number;
  skipped: string[];
  audit_detail: string;
}

export interface BackupArchive {
  filename: string;
  path: string;
  size_bytes: number;
  sha256: string;
  entries: number;
  created_at: string;
  included_paths: string[];
}

export interface BackupVerifyResult {
  valid: boolean;
  path: string;
  archive_sha256: string;
  expected_sha256: string | null;
  entries: number;
  reason: string;
}

export interface BackupRestoreResult {
  restored_files: string[];
  safety_copy: string | null;
  restart_required: boolean;
  message: string;
}

export interface HashResult {
  path: string;
  sha256: string;
  expected: string | null;
  matched: boolean | null;
}

export interface LargeFileItem {
  path: string;
  size_bytes: number;
  modified: string;
}

export interface DuplicateGroup {
  sha256: string;
  size_bytes: number;
  files: string[];
}

export interface FileScanResult {
  root: string;
  scanned_files: number;
  min_large_bytes: number;
  large_files: LargeFileItem[];
  duplicate_groups: DuplicateGroup[];
  capability: CapabilityInfo;
}

export interface SmartDisk {
  name: string;
  health: string;
  media_type: string | null;
  size_bytes: number | null;
  temperature_c: number | null;
  details: string[];
}

export interface SmartStatus {
  collected_at: string;
  capability: CapabilityInfo;
  disks: SmartDisk[];
}

export interface MaintenanceCounts {
  metric_samples: number;
  process_snapshots: number;
  connections: number;
  alerts: number;
  audit_log: number;
  maintenance_records: number;
}

export interface StartupItem {
  id: string;
  source: string;
  location: string;
  name: string;
  command: string;
  path: string | null;
  signed: boolean | null;
  signer: string | null;
  enabled: boolean;
  risk: RiskLevel;
  evidence: string;
}

export interface ScheduledTaskInfo {
  name: string;
  task_path: string;
  state: string;
  author: string | null;
}

export interface ServiceEntry {
  name: string;
  display_name: string;
  status: string;
  start_type: string;
  path: string | null;
  exe_path: string | null;
  signed: boolean | null;
}

export interface StartupSnapshot {
  collected_at: string;
  items: StartupItem[];
  scheduled_tasks: ScheduledTaskInfo[];
  services: ServiceEntry[];
  registry_capability: CapabilityInfo;
  startup_folder_capability: CapabilityInfo;
  tasks_capability: CapabilityInfo;
  services_capability: CapabilityInfo;
  signature_capability: CapabilityInfo;
}

export interface SignatureTarget {
  kind: 'startup' | 'service';
  id: string;
  path: string;
}

export interface SignatureResult {
  kind: 'startup' | 'service';
  id: string;
  signed: boolean | null;
  signer: string | null;
  method: string;
}

export interface BaselineEntry {
  id: number;
  label: string;
  created_at: string;
  sha256: string;
  item_count: number;
}

export interface BaselineDiffItem {
  category: string;
  key: string;
  before: string | null;
  after: string | null;
  signed: boolean | null;
  evidence: string;
}

export interface BaselineDiff {
  baseline_id: number;
  baseline_label: string;
  created_at: string;
  added: BaselineDiffItem[];
  removed: BaselineDiffItem[];
  changed: BaselineDiffItem[];
  unsigned_added: BaselineDiffItem[];
}

export interface AlertRule {
  id: string;
  name: string;
  enabled: boolean;
  threshold: number;
  duration_secs: number;
  cooldown_secs: number;
  level: RiskLevel;
  updated_at: string;
}

export interface AlertRuleUpdate {
  id: string;
  enabled?: boolean;
  threshold?: number;
  duration_secs?: number;
  cooldown_secs?: number;
  level?: RiskLevel;
}

export interface AlertRuleUpdateResult {
  rules: AlertRule[];
}

export interface AuditLogItem {
  id: number;
  ts: string;
  action: string;
  target: string;
  operator: string;
  result: string;
  detail: string | null;
}

export interface AuditLogResponse {
  items: AuditLogItem[];
  total: number;
}

export interface FirewallBlockRule {
  name: string;
  program: string | null;
  action: string | null;
  enabled: boolean;
}

export interface FirewallBlocksResponse {
  rules: FirewallBlockRule[];
  capability: CapabilityInfo;
}

export interface TraySettingsInfo {
  close_to_tray: boolean;
  desktop_notifications: boolean;
  sampling_paused: boolean;
  tray_capability: CapabilityInfo;
}
