use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};

pub const BOOTSTRAP_FILE: &str = "bootstrap.json";
pub const DB_FILE: &str = "localguard.db";
pub const MIN_FREE_SPACE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BootstrapConfig {
    pub data_dir: Option<String>,
    pub geoip_path: Option<String>,
    #[serde(default)]
    pub close_to_tray: Option<bool>,
    #[serde(default)]
    pub desktop_notifications: Option<bool>,
}

/// 固定配置目录，与用户自定义的数据目录解耦，避免修改数据目录后找不到引导配置。
pub fn fixed_config_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("LocalGuard");
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn bootstrap_path() -> PathBuf {
    fixed_config_dir().join(BOOTSTRAP_FILE)
}

pub fn load_bootstrap() -> BootstrapConfig {
    fs::read_to_string(bootstrap_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_bootstrap(config: &BootstrapConfig) -> AppResult<()> {
    let dir = fixed_config_dir();
    fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!("{BOOTSTRAP_FILE}.tmp"));
    fs::write(&tmp, serde_json::to_string_pretty(config)?)?;
    atomic_replace_file(&tmp, &dir.join(BOOTSTRAP_FILE))?;
    Ok(())
}

/// 配置优先级：LOCALGUARD_DATA_DIR 环境变量 > bootstrap.json > 默认固定配置目录
pub fn resolve_data_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("LOCALGUARD_DATA_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir.trim());
        }
    }
    let bootstrap = load_bootstrap();
    if let Some(dir) = bootstrap.data_dir {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir.trim());
        }
    }
    fixed_config_dir()
}

pub fn default_data_dir() -> PathBuf {
    fixed_config_dir()
}

pub(crate) fn normalized_lower(path: &Path) -> String {
    let s = path.to_string_lossy().to_lowercase();
    s.trim_start_matches(r"\\?\").trim_end_matches('\\').trim_end_matches('/').to_string()
}

pub fn is_system_critical(path: &Path) -> bool {
    let value = normalized_lower(path);
    let components: Vec<String> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(|s| s.to_lowercase()))
        .collect();
    // 拦截任意驱动器根目录（如 C:\）
    if components.len() <= 2 && path.is_absolute() {
        return true;
    }
    let system_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".into())
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_lowercase();
    let roots = [
        system_root.clone(),
        format!("{system_root}\\system32"),
        format!("{system_root}\\syswow64"),
        format!("{system_root}\\winsxs"),
        r"c:\$recycle.bin".to_string(),
        r"c:\system volume information".to_string(),
        r"c:\program files".to_string(),
        r"c:\program files (x86)".to_string(),
        r"c:\programdata\microsoft".to_string(),
    ];
    roots.iter().any(|r| value == *r || value.starts_with(&format!("{r}\\")))
}

#[cfg(windows)]
fn available_space(path: &Path) -> AppResult<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows::{core::PCWSTR, Win32::Storage::FileSystem::GetDiskFreeSpaceExW};
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut free = 0u64;
    unsafe {
        GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), Some(&mut free), None, None)
            .map_err(|e| AppError::Collector(format!("查询磁盘剩余空间失败: {e}")))?;
    }
    Ok(free)
}

#[cfg(not(windows))]
fn available_space(_path: &Path) -> AppResult<u64> {
    Ok(u64::MAX)
}

/// 校验目标数据目录：绝对路径、无穿越/非法字符、非系统关键目录、可创建、可写且空间充足。
pub fn validate_target_dir(input: &str, required_bytes: u64) -> AppResult<PathBuf> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidArg("目标目录不能为空".into()));
    }
    if trimmed.chars().any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*')) {
        return Err(AppError::InvalidArg("目标目录包含非法字符（<>\"|?* 或控制字符）".into()));
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err(AppError::InvalidArg("目标目录必须是绝对路径".into()));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(AppError::InvalidArg("目标目录不允许包含 .. 或 . 路径穿越段".into()));
    }
    #[cfg(windows)]
    {
        if !matches!(path.components().next(), Some(Component::Prefix(_))) {
            return Err(AppError::InvalidArg("Windows 路径必须包含盘符或 UNC 前缀".into()));
        }
        for comp in path.components() {
            if let Some(s) = comp.as_os_str().to_str() {
                if s.ends_with('.') || s.ends_with(' ') {
                    return Err(AppError::InvalidArg("目录名不能以点或空格结尾".into()));
                }
            }
        }
    }

    // 对已存在的最近祖先做 canonicalize，防止通过符号链接/junction 指向系统目录
    let mut ancestor = path.as_path();
    while !ancestor.exists() {
        match ancestor.parent() {
            Some(p) => ancestor = p,
            None => break,
        }
    }
    if ancestor.exists() {
        let resolved = fs::canonicalize(ancestor)?;
        if is_system_critical(&resolved) {
            return Err(AppError::InvalidArg("目标不能指向 Windows/System32 等系统关键目录".into()));
        }
    }
    fs::create_dir_all(&path)?;
    let final_path = fs::canonicalize(&path)?;
    if is_system_critical(&final_path) {
        return Err(AppError::InvalidArg("目标不能指向 Windows/System32 等系统关键目录".into()));
    }

    let free = available_space(&final_path)?;
    let needed = required_bytes.saturating_add(MIN_FREE_SPACE_BYTES);
    if free < needed {
        return Err(AppError::Collector(format!(
            "目标磁盘可用空间不足（需要至少 {} MB）",
            needed / (1024 * 1024)
        )));
    }

    let probe = final_path.join(format!(".localguard-write-test-{}.tmp", std::process::id()));
    let write_result = (|| -> AppResult<()> {
        let mut f = File::create(&probe)?;
        f.write_all(&vec![0x5A; 4096])?;
        f.sync_all()?;
        Ok(())
    })();
    let _ = fs::remove_file(&probe);
    write_result?;
    Ok(final_path)
}

pub fn sha256_file(path: &Path) -> AppResult<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub fn db_size(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

#[cfg(windows)]
pub(crate) fn atomic_replace_file(from: &Path, to: &Path) -> AppResult<()> {
    use windows::{core::{HSTRING, PCWSTR}, Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING}};
    let from_w = HSTRING::from(from.to_string_lossy().as_ref());
    let to_w = HSTRING::from(to.to_string_lossy().as_ref());
    unsafe {
        MoveFileExW(
            PCWSTR(from_w.as_wide().as_ptr()),
            PCWSTR(to_w.as_wide().as_ptr()),
            MOVEFILE_REPLACE_EXISTING,
        )
    }
    .map_err(|e| AppError::Collector(format!("原子替换文件失败: {e}")))
}

#[cfg(not(windows))]
pub(crate) fn atomic_replace_file(from: &Path, to: &Path) -> AppResult<()> {
    fs::rename(from, to)?;
    Ok(())
}

/// 先执行 WAL checkpoint(TRUNCATE)，再复制到临时文件、校验大小与 SHA-256，最后原子重命名。
pub fn migrate_database(old_db: &Path, new_db: &Path) -> AppResult<u64> {
    if !old_db.exists() {
        return Err(AppError::Collector("当前数据库文件不存在，无法迁移".into()));
    }
    let new_dir = new_db.parent().ok_or_else(|| AppError::InvalidArg("目标数据库路径无效".into()))?;
    fs::create_dir_all(new_dir)?;

    {
        let conn = Connection::open(old_db)?;
        let busy: i32 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        if busy != 0 {
            return Err(AppError::Collector("数据库存在未完成的写入事务，请稍后重试迁移".into()));
        }
    }

    let tmp = new_dir.join("localguard.db.migrate.tmp");
    let copy_result = (|| -> AppResult<u64> {
        let copied = fs::copy(old_db, &tmp)?;
        let old_size = db_size(old_db);
        let old_hash = sha256_file(old_db)?;
        let tmp_hash = sha256_file(&tmp)?;
        if copied != old_size || old_hash != tmp_hash {
            return Err(AppError::Collector("迁移副本校验失败（大小或 SHA-256 不一致）".into()));
        }
        atomic_replace_file(&tmp, new_db)?;
        // checkpoint(TRUNCATE) 后清理目标目录残留的 WAL/SHM，避免旧会话文件干扰
        let _ = fs::remove_file(new_dir.join("localguard.db-wal"));
        let _ = fs::remove_file(new_dir.join("localguard.db-shm"));
        Ok(copied)
    })();
    if copy_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    copy_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("localguard-test-{tag}-{stamp}"))
    }

    #[test]
    fn rejects_relative_traversal_and_illegal_chars() {
        assert!(validate_target_dir("relative/path", 0).is_err());
        assert!(validate_target_dir(r"C:\Data\..\Windows", 0).is_err());
        assert!(validate_target_dir(r"C:\Data\bad?name", 0).is_err());
        assert!(validate_target_dir(r"C:\Data\bad|name", 0).is_err());
        assert!(validate_target_dir("", 0).is_err());
    }

    #[test]
    fn rejects_system_critical_directories() {
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        assert!(is_system_critical(Path::new(&sysroot)));
        assert!(is_system_critical(&PathBuf::from(&sysroot).join("System32")));
        assert!(is_system_critical(Path::new(r"C:\")));
        assert!(validate_target_dir(&sysroot, 0).is_err());
        assert!(validate_target_dir(&PathBuf::from(&sysroot).join("System32").to_string_lossy(), 0).is_err());
    }

    #[test]
    fn accepts_writable_absolute_directory() {
        let dir = temp_dir("valid");
        let result = validate_target_dir(&dir.to_string_lossy(), 0);
        assert!(result.is_ok(), "{:?}", result.err());
        assert!(result.unwrap().join(".localguard-write-test").parent().is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_checkpoint_copy_and_hash_match() {
        let old_dir = temp_dir("old");
        let new_dir = temp_dir("new");
        fs::create_dir_all(&old_dir).unwrap();
        fs::create_dir_all(&new_dir).unwrap();
        let old_db = old_dir.join(DB_FILE);
        let new_db = new_dir.join(DB_FILE);
        {
            let conn = Connection::open(&old_db).unwrap();
            conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t (id INTEGER, v TEXT); INSERT INTO t VALUES (1, '健康检查');").unwrap();
        }
        let copied = migrate_database(&old_db, &new_db).unwrap();
        assert_eq!(copied, db_size(&old_db));
        assert_eq!(sha256_file(&old_db).unwrap(), sha256_file(&new_db).unwrap());
        let conn = Connection::open(&new_db).unwrap();
        let v: String = conn.query_row("SELECT v FROM t WHERE id=1", [], |r| r.get(0)).unwrap();
        assert_eq!(v, "健康检查");
        drop(conn);
        let _ = fs::remove_dir_all(&old_dir);
        let _ = fs::remove_dir_all(&new_dir);
    }
}
