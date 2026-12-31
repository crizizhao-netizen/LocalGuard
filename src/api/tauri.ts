import { invoke } from '@tauri-apps/api/core';
import type {
  AlertRule,
  AlertRuleUpdate,
  AlertRuleUpdateResult,
  AlertsResponse,
  AuditLogResponse,
  BackupArchive,
  BackupRestoreResult,
  BackupVerifyResult,
  BaselineDiff,
  BaselineEntry,
  CleanupPreview,
  CleanupResult,
  ConfirmToken,
  DashboardData,
  DataDirChangeResult,
  ExportResponse,
  FileScanResult,
  FirewallBlocksResponse,
  GeoIpStatus,
  HashResult,
  HistoryResponse,
  MaintenanceCounts,
  NetworkSnapshot,
  PrivacySnapshot,
  ProcessListResponse,
  RulesReloadResult,
  SampleStatus,
  SettingsInfo,
  SignatureInfo,
  SignatureResult,
  SignatureTarget,
  SmartStatus,
  StartupSnapshot,
  TraySettingsInfo,
  WhitelistItem,
} from '../types';

// 仅允许调用 src-tauri 中显式注册的白名单命令；不引入任何 HTTP 客户端。
export const api = {
  getDashboard: () => invoke<DashboardData>('get_dashboard'),
  getResources: () => invoke<DashboardData['resources']>('get_resources'),
  getProcesses: () => invoke<ProcessListResponse>('get_processes'),
  getHistory: (range: '1h' | '24h' | '7d') =>
    invoke<HistoryResponse>('get_history', { range }),
  getSampleStatus: () => invoke<SampleStatus>('get_sample_status'),
  setSampleInterval: (secs: number) =>
    invoke<SampleStatus>('set_sample_interval', { secs }),
  getSettings: () => invoke<SettingsInfo>('get_settings'),
  setRetentionDays: (days: number) =>
    invoke<SettingsInfo>('set_retention_days', { days }),
  requestElevate: () => invoke<string>('request_elevate'),
  verifyProcessSignature: (path: string) =>
    invoke<SignatureInfo>('verify_process_signature', { path }),

  // 阶段 2：数据去向
  getNetworkSnapshot: () => invoke<NetworkSnapshot>('get_network_snapshot'),
  listWhitelist: () => invoke<WhitelistItem[]>('list_whitelist'),
  addWhitelist: (kind: string, value: string, note: string | null) =>
    invoke<WhitelistItem[]>('add_whitelist', { kind, value, note }),
  removeWhitelist: (id: number) => invoke<WhitelistItem[]>('remove_whitelist', { id }),
  exportConnections: (range: string, format: 'csv' | 'json') =>
    invoke<ExportResponse>('export_connections', { range, format }),
  getAlerts: (limit: number = 200) => invoke<AlertsResponse>('get_alerts', { limit }),

  // 阶段 2：防监控检测
  getPrivacySnapshot: () => invoke<PrivacySnapshot>('get_privacy_snapshot'),

  // 阶段 2：本地配置与数据目录
  setDataDir: (path: string, migrate: boolean) =>
    invoke<DataDirChangeResult>('set_data_dir', { path, migrate }),
  resetDataDir: () => invoke<DataDirChangeResult>('reset_data_dir'),
  setGeoipPath: (path: string | null) => invoke<GeoIpStatus>('set_geoip_path', { path }),
  reloadRemoteRules: () => invoke<RulesReloadResult>('reload_remote_rules'),

  // 阶段 3：数据维护
  getCleanupPreview: () => invoke<CleanupPreview>('get_cleanup_preview'),
  requestCleanupToken: (paths: string[]) => invoke<ConfirmToken>('request_cleanup_token', { paths }),
  executeCleanup: (paths: string[], token: string) =>
    invoke<CleanupResult>('execute_cleanup', { paths, token }),
  listBackups: () => invoke<BackupArchive[]>('list_backups'),
  createBackup: (extraDirs: string[]) => invoke<BackupArchive>('create_backup', { extraDirs }),
  verifyBackup: (path: string) => invoke<BackupVerifyResult>('verify_backup', { path }),
  requestRestoreToken: (path: string) => invoke<ConfirmToken>('request_restore_token', { path }),
  restoreBackup: (path: string, token: string) =>
    invoke<BackupRestoreResult>('restore_backup', { path, token }),
  hashFile: (path: string, expected: string | null) =>
    invoke<HashResult>('hash_file', { path, expected }),
  scanFiles: (root: string, minLargeMb?: number) =>
    invoke<FileScanResult>('scan_files', { root, minLargeMb }),
  getSmartStatus: () => invoke<SmartStatus>('get_smart_status'),
  getMaintenanceCounts: () => invoke<MaintenanceCounts>('get_maintenance_counts'),
  purgeOldData: (days: number) => invoke<number>('purge_old_data', { days }),
  requestClearHistoryToken: () => invoke<ConfirmToken>('request_clear_history_token'),
  clearAllHistory: (token: string) => invoke<null>('clear_all_history', { token }),
  requestSecureDeleteToken: (path: string) =>
    invoke<ConfirmToken>('request_secure_delete_token', { path }),
  secureDeleteFile: (path: string, token: string) =>
    invoke<string>('secure_delete_file', { path, token }),
  exportFullReport: (format: 'csv' | 'json' | 'html') =>
    invoke<ExportResponse>('export_full_report', { format }),

  // 阶段 3：启动项与基线
  getStartupSnapshot: () => invoke<StartupSnapshot>('get_startup_snapshot'),
  verifyStartupSignatures: (targets: SignatureTarget[]) =>
    invoke<SignatureResult[]>('verify_startup_signatures', { targets }),
  requestStartupToggleToken: (id: string, enable: boolean) =>
    invoke<ConfirmToken>('request_startup_toggle_token', { id, enable }),
  toggleStartupItem: (id: string, enable: boolean, token: string) =>
    invoke<string>('toggle_startup_item', { id, enable, token }),
  listBaselines: () => invoke<BaselineEntry[]>('list_baselines'),
  saveBaseline: (label: string) => invoke<BaselineEntry>('save_baseline', { label }),
  compareBaseline: (id: number) => invoke<BaselineDiff>('compare_baseline', { id }),
  requestDeleteBaselineToken: (id: number) =>
    invoke<ConfirmToken>('request_delete_baseline_token', { id }),
  deleteBaseline: (id: number, token: string) =>
    invoke<null>('delete_baseline', { id, token }),

  // 阶段 3：告警规则、审计与应急处置
  listAlertsFiltered: (limit?: number, level?: string, unreadOnly?: boolean) =>
    invoke<AlertsResponse>('list_alerts', { limit, level, unreadOnly }),
  setAlertsAcknowledged: (ids: number[], acknowledged: boolean) =>
    invoke<number>('set_alerts_acknowledged', { ids, acknowledged }),
  listAlertRules: () => invoke<AlertRule[]>('list_alert_rules'),
  saveAlertRule: (rule: AlertRuleUpdate) =>
    invoke<AlertRuleUpdateResult>('save_alert_rule', { rule }),
  listAuditLogs: (limit?: number) => invoke<AuditLogResponse>('list_audit_logs', { limit }),
  requestEmergencyToken: (action: string, target: string) =>
    invoke<ConfirmToken>('request_emergency_token', { action, target }),
  openInExplorer: (path: string) => invoke<string>('open_in_explorer', { path }),
  terminateProcess: (pid: number, token: string) =>
    invoke<string>('terminate_process', { pid, token }),
  suspendProcess: (pid: number, token: string) =>
    invoke<string>('suspend_process', { pid, token }),
  resumeProcess: (pid: number, token: string) =>
    invoke<string>('resume_process', { pid, token }),
  firewallBlockProgram: (path: string, token: string) =>
    invoke<string>('firewall_block_program', { path, token }),
  firewallUnblockProgram: (ruleName: string, token: string) =>
    invoke<string>('firewall_unblock_program', { ruleName, token }),
  listFirewallBlocks: () => invoke<FirewallBlocksResponse>('list_firewall_blocks'),

  // 阶段 3：托盘与通知
  getTraySettings: () => invoke<TraySettingsInfo>('get_tray_settings'),
  setTraySettings: (closeToTray: boolean, desktopNotifications: boolean) =>
    invoke<SettingsInfo>('set_tray_settings', { closeToTray, desktopNotifications }),
  setSamplingPaused: (paused: boolean) => invoke<boolean>('set_sampling_paused', { paused }),
  showMainWindow: () => invoke<null>('show_main_window'),
};
