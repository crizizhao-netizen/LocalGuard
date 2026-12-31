CREATE TABLE IF NOT EXISTS metric_samples (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  ts_epoch INTEGER NOT NULL,
  cpu_pct REAL NOT NULL,
  mem_pct REAL NOT NULL,
  disk_read_bps INTEGER NOT NULL,
  disk_write_bps INTEGER NOT NULL,
  net_rx_bps INTEGER NOT NULL,
  net_tx_bps INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_metric_ts_epoch ON metric_samples(ts_epoch);

CREATE TABLE IF NOT EXISTS process_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  ts_epoch INTEGER NOT NULL,
  pid INTEGER NOT NULL,
  parent_pid INTEGER,
  name TEXT NOT NULL,
  path TEXT,
  cmdline TEXT,
  cpu_pct REAL NOT NULL,
  mem_bytes INTEGER NOT NULL,
  disk_read_bps INTEGER NOT NULL,
  disk_write_bps INTEGER NOT NULL,
  run_time_secs INTEGER NOT NULL,
  signed INTEGER,
  signer TEXT,
  status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_process_ts ON process_snapshots(ts_epoch);

CREATE TABLE IF NOT EXISTS connections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  ts_epoch INTEGER NOT NULL,
  pid INTEGER NOT NULL,
  process_name TEXT,
  process_path TEXT,
  local_addr TEXT NOT NULL,
  local_port INTEGER NOT NULL,
  remote_addr TEXT NOT NULL,
  remote_port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  state TEXT,
  geo_country TEXT,
  addr_kind TEXT,
  observed_duration_secs INTEGER,
  bytes_sent INTEGER,
  bytes_recv INTEGER
);
CREATE INDEX IF NOT EXISTS idx_conn_ts ON connections(ts_epoch);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  ts_epoch INTEGER NOT NULL,
  rule_id TEXT NOT NULL,
  level TEXT NOT NULL,
  confidence TEXT NOT NULL DEFAULT 'medium',
  title TEXT NOT NULL,
  evidence TEXT NOT NULL,
  advice TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'system',
  acknowledged INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts_epoch);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_ts ON alerts(rule_id, ts_epoch);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  ts_epoch INTEGER NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  operator TEXT NOT NULL,
  result TEXT NOT NULL,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts_epoch);

CREATE TABLE IF NOT EXISTS baseline_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  sha256 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS whitelist (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  note TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(kind, value)
);

CREATE TABLE IF NOT EXISTS maintenance_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  bytes_affected INTEGER NOT NULL DEFAULT 0,
  detail TEXT
);

CREATE TABLE IF NOT EXISTS alert_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  threshold REAL NOT NULL,
  duration_secs INTEGER NOT NULL DEFAULT 0,
  cooldown_secs INTEGER NOT NULL DEFAULT 600,
  level TEXT NOT NULL DEFAULT 'warning',
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_rules_enabled ON alert_rules(enabled);
