use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::{write::FileOptions, CompressionMethod, ZipArchive, ZipWriter};

use crate::{
    config,
    error::{AppError, AppResult},
    types::{BackupArchive, BackupRestoreResult, BackupVerifyResult},
};

const MAX_BACKUP_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_BACKUP_FILES: usize = 20_000;
pub const DB_ENTRY: &str = "localguard/db/localguard.db";
pub const PENDING_RESTORE_FILE: &str = "localguard.db.pending_restore";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFile {
    name: String,
    sha256: String,
    size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupManifest {
    created_at: String,
    archive_sha256: String,
    files: Vec<ManifestFile>,
}

pub fn backup_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("backups")
}

fn stamp() -> String {
    Utc::now().format("%Y%m%d_%H%M%S").to_string()
}

fn hash_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn collect_dir_files(root: &Path, out: &mut Vec<PathBuf>, total: &mut u64) -> AppResult<()> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(path);
                continue;
            }
            if ft.is_file() {
                if out.len() >= MAX_BACKUP_FILES || *total > MAX_BACKUP_BYTES {
                    return Err(AppError::InvalidArg("备份内容超过文件数（20000）或体积（2GB）上限".into()));
                }
                *total += fs::metadata(&path)?.len();
                out.push(path);
            }
        }
    }
    Ok(())
}

fn validate_extra_dir(raw: &str) -> AppResult<PathBuf> {
    let p = PathBuf::from(raw.trim());
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(AppError::InvalidArg("备份目录必须是绝对路径且不含 .. / .".into()));
    }
    if config::is_system_critical(&p) {
        return Err(AppError::InvalidArg("不允许备份系统关键目录".into()));
    }
    if !p.exists() || !p.is_dir() {
        return Err(AppError::InvalidArg("备份目录不存在或不是文件夹".into()));
    }
    Ok(fs::canonicalize(&p)?)
}

/// 创建带时间戳的本地 ZIP 备份与配套 SHA-256 校验清单。
pub fn create_backup(data_dir: &Path, extra_dirs: &[String]) -> AppResult<BackupArchive> {
    fs::create_dir_all(backup_dir(data_dir))?;
    let db_path = data_dir.join(config::DB_FILE);
    if !db_path.exists() {
        return Err(AppError::Collector("当前数据库不存在，无法创建备份".into()));
    }
    // 先做 WAL checkpoint(TRUNCATE)，保证 ZIP 内数据库处于一致状态
    if db_path.with_extension("db-wal").exists() {
        let conn = rusqlite::Connection::open(&db_path)?;
        let busy: i32 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        drop(conn);
        if busy != 0 {
            return Err(AppError::Collector("数据库存在未完成事务，请稍后重试备份".into()));
        }
    }

    let name = format!("LocalGuard_backup_{}.zip", stamp());
    let zip_path = backup_dir(data_dir).join(&name);
    let tmp = backup_dir(data_dir).join(format!("{name}.tmp"));
    let mut included_paths = vec![db_path.to_string_lossy().to_string()];
    let mut entries: Vec<(String, PathBuf)> = vec![(DB_ENTRY.into(), db_path.clone())];
    let mut total_bytes = fs::metadata(&db_path)?.len();

    for raw in extra_dirs {
        let root = validate_extra_dir(raw)?;
        let mut files = Vec::new();
        collect_dir_files(&root, &mut files, &mut total_bytes)?;
        let folder = root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("folder")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect::<String>();
        included_paths.push(root.to_string_lossy().to_string());
        for f in files {
            let rel = f.strip_prefix(&root).unwrap_or(&f);
            let entry_name = format!(
                "extras/{}/{}",
                folder,
                rel.components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/")
            );
            entries.push((entry_name, f));
        }
    }
    if total_bytes > MAX_BACKUP_BYTES {
        return Err(AppError::InvalidArg("备份总大小超过 2GB 上限".into()));
    }

    let write_result = (|| -> AppResult<(Vec<ManifestFile>, usize)> {
        let file = File::create(&tmp)?;
        let mut writer = ZipWriter::new(file);
        let opts: FileOptions<'_, ()> = FileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(0o600);
        let mut manifest_files = Vec::new();
        for (entry_name, path) in &entries {
            let mut data = Vec::new();
            File::open(path)?.read_to_end(&mut data)?;
            let digest = hash_bytes(&data);
            writer.start_file(entry_name, opts)?;
            writer.write_all(&data)?;
            manifest_files.push(ManifestFile {
                name: entry_name.clone(),
                sha256: digest,
                size: data.len() as u64,
            });
        }
        let finished = writer.finish()?;
        finished.sync_all()?;
        Ok((manifest_files, entries.len()))
    })();
    let (manifest_files, entry_count) = match write_result {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    };
    if let Err(e) = config::atomic_replace_file(&tmp, zip_path.as_path()) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    let archive_sha256 = config::sha256_file(&zip_path)?;
    let manifest = BackupManifest { created_at: Utc::now().to_rfc3339(), archive_sha256: archive_sha256.clone(), files: manifest_files };
    let manifest_text = serde_json::to_string_pretty(&manifest)?;
    let manifest_tmp = backup_dir(data_dir).join(format!("{name}.manifest.tmp"));
    fs::write(&manifest_tmp, manifest_text)?;
    let manifest_path = backup_dir(data_dir).join(format!("{name}.sha256.json"));
    config::atomic_replace_file(&manifest_tmp, &manifest_path)?;
    let _ = fs::write(backup_dir(data_dir).join(format!("{name}.sha256")), format!("{archive_sha256}  {name}\n"));

    Ok(BackupArchive {
        filename: name,
        path: zip_path.to_string_lossy().to_string(),
        size_bytes: fs::metadata(&zip_path)?.len(),
        sha256: archive_sha256,
        entries: entry_count,
        created_at: manifest.created_at,
        included_paths,
    })
}

pub fn list_backups(data_dir: &Path) -> AppResult<Vec<BackupArchive>> {
    let dir = backup_dir(data_dir);
    if !dir.exists() {
        return Ok(vec![]);
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("zip") {
            continue;
        }
        let manifest_path = PathBuf::from(format!("{}.sha256.json", path.display()));
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else { continue };
        if !name.starts_with("LocalGuard_backup_") {
            continue;
        }
        let (sha256, created_at, entries) = fs::read_to_string(&manifest_path)
            .ok()
            .and_then(|s| serde_json::from_str::<BackupManifest>(&s).ok())
            .map(|m| (m.archive_sha256, m.created_at, m.files.len()))
            .unwrap_or_else(|| ("未知（缺少校验清单）".into(), "未知".into(), 0));
        out.push(BackupArchive {
            filename: name.to_string(),
            path: path.to_string_lossy().to_string(),
            size_bytes: fs::metadata(&path).map(|m| m.len()).unwrap_or(0),
            sha256,
            entries,
            created_at,
            included_paths: vec![],
        });
    }
    out.sort_by(|a, b| b.filename.cmp(&a.filename));
    Ok(out)
}

/// 校验 ZIP 内每个条目的 SHA-256 与清单一致，可独立用于篡改检测测试。
pub fn verify_zip_entries(zip_path: &Path, expected: &[ManifestFile]) -> AppResult<(bool, usize, String)> {
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| AppError::Collector(format!("无法打开 ZIP 备份: {e}")))?;
    let mut verified = 0usize;
    for exp in expected {
        let mut entry = archive
            .by_name(&exp.name)
            .map_err(|e| AppError::Collector(format!("ZIP 缺少条目 {}: {e}", exp.name)))?;
        if entry.enclosed_name().is_none() {
            return Ok((false, verified, format!("条目 {} 含非法路径", exp.name)));
        }
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        if data.len() as u64 != exp.size || hash_bytes(&data) != exp.sha256 {
            return Ok((false, verified, format!("条目 {} 内容校验失败（大小或 SHA-256 不一致）", exp.name)));
        }
        verified += 1;
    }
    Ok((true, verified, "ZIP 条目 SHA-256 全部一致".into()))
}

pub fn verify_backup(zip_path: &Path) -> AppResult<BackupVerifyResult> {
    let path_s = zip_path.to_string_lossy().to_string();
    let actual = config::sha256_file(zip_path)?;
    let manifest_path = PathBuf::from(format!("{}.sha256.json", zip_path.display()));
    let manifest = fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|s| serde_json::from_str::<BackupManifest>(&s).ok());
    let Some(manifest) = manifest else {
        return Ok(BackupVerifyResult {
            valid: false,
            path: path_s,
            archive_sha256: actual,
            expected_sha256: None,
            entries: 0,
            reason: "缺少配套 SHA-256 校验清单，拒绝恢复".into(),
        });
    };
    if actual != manifest.archive_sha256 {
        return Ok(BackupVerifyResult {
            valid: false,
            path: path_s,
            archive_sha256: actual,
            expected_sha256: Some(manifest.archive_sha256),
            entries: manifest.files.len(),
            reason: "归档 SHA-256 与校验清单不一致，疑似被篡改或损坏".into(),
        });
    }
    match verify_zip_entries(zip_path, &manifest.files) {
        Ok((true, entries, reason)) => Ok(BackupVerifyResult {
            valid: true,
            path: path_s,
            archive_sha256: actual,
            expected_sha256: Some(manifest.archive_sha256),
            entries,
            reason,
        }),
        Ok((false, entries, reason)) => Ok(BackupVerifyResult {
            valid: false,
            path: path_s,
            archive_sha256: actual,
            expected_sha256: Some(manifest.archive_sha256),
            entries,
            reason,
        }),
        Err(e) => Ok(BackupVerifyResult {
            valid: false,
            path: path_s,
            archive_sha256: actual,
            expected_sha256: Some(manifest.archive_sha256),
            entries: 0,
            reason: e.to_string(),
        }),
    }
}

/// 启动时应用待恢复数据库：此时尚无活跃 SQLite 连接，可安全原子替换。
/// 返回是否确实应用了待恢复文件。
pub fn apply_pending_restore(data_dir: &Path) -> AppResult<bool> {
    let pending = data_dir.join(PENDING_RESTORE_FILE);
    if !pending.exists() {
        return Ok(false);
    }
    config::atomic_replace_file(&pending, &data_dir.join(config::DB_FILE))?;
    let _ = fs::remove_file(data_dir.join("localguard.db-wal"));
    let _ = fs::remove_file(data_dir.join("localguard.db-shm"));
    Ok(true)
}

/// 恢复前先校验 ZIP + SHA-256；覆盖前自动保存当前数据库副本。
/// Windows 上若当前数据库正被本软件占用，则落盘为待恢复文件，重启后再原子替换。
pub fn restore_backup(data_dir: &Path, zip_path: &Path) -> AppResult<BackupRestoreResult> {
    let allowed = fs::canonicalize(backup_dir(data_dir))?;
    let target = fs::canonicalize(zip_path)?;
    if !target.starts_with(&allowed) || target.extension().and_then(|s| s.to_str()) != Some("zip") {
        return Err(AppError::InvalidArg("仅允许恢复位于本软件 backups 目录下的 ZIP 备份".into()));
    }
    let check = verify_backup(&target)?;
    if !check.valid {
        return Err(AppError::Collector(format!("备份校验失败：{}", check.reason)));
    }

    let safety_copy = {
        let db_path = data_dir.join(config::DB_FILE);
        if db_path.exists() {
            let copy = backup_dir(data_dir).join(format!("pre_restore_{}.db", stamp()));
            config::migrate_database(&db_path, &copy)?;
            Some(copy.to_string_lossy().to_string())
        } else {
            None
        }
    };

    let manifest: BackupManifest = serde_json::from_str(
        &fs::read_to_string(PathBuf::from(format!("{}.sha256.json", target.display())))?
    )?;
    let mut archive = ZipArchive::new(File::open(&target)?)?;
    let mut restored = Vec::new();
    let mut staged_only = false;
    let restored_root = data_dir.join("restored").join(stamp());

    if let Ok(mut entry) = archive.by_name(DB_ENTRY) {
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        let expected = manifest
            .files
            .iter()
            .find(|f| f.name == DB_ENTRY)
            .ok_or_else(|| AppError::Collector("备份清单缺少数据库条目，拒绝恢复".into()))?;
        let digest = hash_bytes(&data);
        if digest != expected.sha256 || data.len() as u64 != expected.size {
            return Err(AppError::Collector("恢复数据 SHA-256 与清单不一致，拒绝恢复".into()));
        }
        let pending = data_dir.join(PENDING_RESTORE_FILE);
        fs::write(&pending, &data)?;
        // 若数据库正被活跃连接占用（Windows 常见），保留待恢复文件，下次启动时由 apply_pending_restore 完成替换
        if config::atomic_replace_file(&pending, &data_dir.join(config::DB_FILE)).is_ok() {
            let _ = fs::remove_file(data_dir.join("localguard.db-wal"));
            let _ = fs::remove_file(data_dir.join("localguard.db-shm"));
        } else {
            staged_only = true;
        }
        restored.push(config::DB_FILE.to_string());
    }

    if manifest.files.iter().any(|f| f.name.starts_with("extras/")) {
        fs::create_dir_all(&restored_root)?;
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i)?;
            let Some(enclosed) = entry.enclosed_name() else { continue };
            if !enclosed.starts_with("extras") {
                continue;
            }
            let rel: PathBuf = enclosed.components().skip(1).collect();
            let dest = restored_root.join(rel);
            if entry.is_dir() {
                fs::create_dir_all(&dest)?;
            } else {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut data = Vec::new();
                entry.read_to_end(&mut data)?;
                fs::write(&dest, &data)?;
                restored.push(dest.to_string_lossy().to_string());
            }
        }
    }

    let message = if staged_only {
        "备份校验通过并已暂存为待恢复数据库；当前数据库正被占用，请重启 LocalGuard 使其生效（当前数据库安全副本已保存）。".into()
    } else {
        "备份校验通过并已恢复；当前数据库已另存副本，请重启软件使恢复结果生效。".into()
    };
    Ok(BackupRestoreResult {
        restored_files: restored,
        safety_copy,
        restart_required: true,
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("lg-backup-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn backup_zip_manifest_verifies_and_detects_tamper() {
        let data_dir = tmp("verify");
        {
            let conn = rusqlite::Connection::open(data_dir.join("localguard.db")).unwrap();
            conn.execute_batch("CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('备份校验');").unwrap();
        }
        let extra = tmp("extra");
        fs::write(extra.join("note.txt"), b"important local data").unwrap();
        let archive = create_backup(&data_dir, &[extra.to_string_lossy().to_string()]).unwrap();
        assert!(archive.entries >= 2);
        let check = verify_backup(Path::new(&archive.path)).unwrap();
        assert!(check.valid, "{}", check.reason);

        // 篡改归档字节：校验清单必须拦截
        let mut bytes = fs::read(&archive.path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        fs::write(&archive.path, &bytes).unwrap();
        let bad = verify_backup(Path::new(&archive.path)).unwrap();
        assert!(!bad.valid);
        assert!(bad.reason.contains("SHA-256"));

        let _ = fs::remove_dir_all(&data_dir);
        let _ = fs::remove_dir_all(&extra);
    }

    #[test]
    fn restores_db_with_safety_copy() {
        let data_dir = tmp("restore");
        {
            let conn = rusqlite::Connection::open(data_dir.join("localguard.db")).unwrap();
            conn.execute_batch("CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('原始');").unwrap();
        }
        let archive = create_backup(&data_dir, &[]).unwrap();
        {
            let conn = rusqlite::Connection::open(data_dir.join("localguard.db")).unwrap();
            conn.execute_batch("UPDATE t SET v='被修改';").unwrap();
        }
        let res = restore_backup(&data_dir, Path::new(&archive.path)).unwrap();
        assert!(res.restart_required);
        assert!(res.safety_copy.is_some());
        let conn = rusqlite::Connection::open(data_dir.join("localguard.db")).unwrap();
        let v: String = conn.query_row("SELECT v FROM t", [], |r| r.get(0)).unwrap();
        assert_eq!(v, "原始");
        drop(conn);
        let _ = fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn rejects_system_critical_extra_dir() {
        let data_dir = tmp("reject");
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        assert!(create_backup(&data_dir, &[sys]).is_err());
        let _ = fs::remove_dir_all(&data_dir);
    }
}
