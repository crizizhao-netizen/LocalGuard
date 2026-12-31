use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use chrono::Utc;
use sha2::{Digest, Sha256};

use crate::{
    error::{AppError, AppResult},
    types::{CapabilityInfo, CleanupCategory, CleanupFile, CleanupPreview, CleanupResult},
};

const MAX_DEPTH: usize = 3;
const MAX_FILES: usize = 5000;
pub const MIN_FILE_AGE_SECS: u64 = 600; // 跳过 10 分钟内新建的临时文件，避免误删正在使用的文件

#[derive(Debug, Clone)]
pub struct CleanupRoot {
    pub id: &'static str,
    pub label: &'static str,
    pub path: PathBuf,
    pub recursive: bool,
}

fn canonical_existing(path: PathBuf) -> Option<PathBuf> {
    path.exists().then(|| fs::canonicalize(&path).ok()).flatten()
}

pub fn cleanup_roots(data_dir: &Path) -> Vec<CleanupRoot> {
    let mut roots = Vec::new();
    let user_temp = std::env::var("TEMP")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var("TMP").ok().map(PathBuf::from))
        .and_then(canonical_existing);
    if let Some(p) = user_temp {
        roots.push(CleanupRoot { id: "user_temp", label: "用户临时目录 (%TEMP%)", path: p, recursive: true });
    }
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let sys_temp = canonical_existing(PathBuf::from(sys_root).join("Temp"));
    if let Some(p) = sys_temp {
        roots.push(CleanupRoot { id: "system_temp", label: "系统临时目录 (Windows\\Temp)", path: p, recursive: false });
    }
    let app_cache = canonical_existing(data_dir.join("cache"));
    if let Some(p) = app_cache {
        roots.push(CleanupRoot { id: "app_cache", label: "LocalGuard 缓存目录", path: p, recursive: true });
    }
    roots
}

#[cfg(windows)]
fn is_reparse_point(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    fs::symlink_metadata(path)
        .map(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
        .unwrap_or(true)
}

#[cfg(not(windows))]
fn is_reparse_point(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
}

fn normalized(path: &Path) -> String {
    path.to_string_lossy().to_lowercase().trim_start_matches(r"\\?\").trim_end_matches('\\').to_string()
}

fn under_root(path: &Path, root: &Path) -> bool {
    let p = normalized(path);
    let r = normalized(root);
    p == r || p.starts_with(&format!("{r}\\"))
}

/// 清理目标安全判定：必须位于允许的根目录内、非系统关键目录（除明确列出的系统 Temp 根）、
/// 非符号链接/junction、非软件自身数据库与运行文件，且距离修改时间超过安全窗口。
pub fn classify_cleanup_target(
    path: &Path,
    roots: &[CleanupRoot],
    min_age_secs: u64,
    now_epoch: u64,
) -> Result<&'static str, String> {
    // 防止调用方传入异常的 now_epoch 绕过 10 分钟安全窗口
    let real_now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let now_epoch = if now_epoch.abs_diff(real_now) > 300 { real_now } else { now_epoch };
    let root = roots
        .iter()
        .find(|r| under_root(path, &r.path))
        .ok_or_else(|| "不在允许清理的临时/缓存目录范围内".to_string())?;
    if root.path == path {
        return Err("不允许删除清理根目录本身".into());
    }
    if is_reparse_point(path) {
        return Err("跳过符号链接或重解析点（防止目录穿越）".into());
    }
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if name.starts_with("localguard.db") || name == "bootstrap.json" {
        return Err("跳过 LocalGuard 自身数据库或配置文件".into());
    }
    if let Ok(exe) = std::env::current_exe() {
        if crate::config::normalized_lower(path) == crate::config::normalized_lower(&exe) {
            return Err("跳过正在运行的程序文件".into());
        }
    }
    if root.id != "system_temp" && crate::config::is_system_critical(path) {
        return Err("跳过系统关键路径".into());
    }
    if let Ok(meta) = fs::metadata(path) {
        if !meta.is_file() {
            return Err("仅清理普通文件，跳过目录或特殊文件".into());
        }
        if let Ok(age) = meta.modified().and_then(|t| t.duration_since(UNIX_EPOCH).ok().ok_or(std::io::Error::other("time"))) {
            if now_epoch.saturating_sub(age.as_secs()) < min_age_secs {
                return Err("文件在最近 10 分钟内被修改，可能仍在使用".into());
            }
        }
    } else {
        return Err("无法读取文件元数据（可能已删除或无权限）".into());
    }
    Ok(root.id)
}

fn visit_dir(
    dir: &Path,
    root: &CleanupRoot,
    roots: &[CleanupRoot],
    depth: usize,
    out: &mut Vec<CleanupFile>,
    skipped: &mut Vec<String>,
    now_epoch: u64,
) {
    if out.len() >= MAX_FILES || depth > MAX_DEPTH || dir != root.path && !root.recursive {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            skipped.push(format!("{}: 无法读取目录 ({e})", dir.display()));
            return;
        }
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_FILES {
            skipped.push("达到单次扫描上限（5000 个文件）".into());
            break;
        }
        let path = entry.path();
        if let Ok(ft) = entry.file_type() {
            if ft.is_dir() {
                if root.recursive && !is_reparse_point(&path) {
                    visit_dir(&path, root, roots, depth + 1, out, skipped, now_epoch);
                } else if !root.recursive {
                    skipped.push(format!("{}: 系统临时目录仅扫描顶层文件", path.display()));
                }
                continue;
            }
        }
        match classify_cleanup_target(&path, roots, MIN_FILE_AGE_SECS, now_epoch) {
            Ok(_) => {
                if let Ok(meta) = fs::metadata(&path) {
                    let modified = meta
                        .modified()
                        .ok()
                        .map(|t| chrono::DateTime::<Utc>::from(t).format("%Y-%m-%d %H:%M").to_string())
                        .unwrap_or_else(|| "未知".into());
                    out.push(CleanupFile {
                        path: path.to_string_lossy().to_string(),
                        size_bytes: meta.len(),
                        category: root.id.to_string(),
                        modified,
                    });
                }
            }
            Err(reason) => skipped.push(format!("{}: {reason}", path.display())),
        }
    }
}

pub fn preview(data_dir: &Path) -> CleanupPreview {
    let roots = cleanup_roots(data_dir);
    let now_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut categories = Vec::new();
    for root in &roots {
        let before = files.len();
        let cap = match fs::read_dir(&root.path) {
            Ok(_) => {
                visit_dir(&root.path, root, &roots, 0, &mut files, &mut skipped, now_epoch);
                CapabilityInfo::full()
            }
            Err(e) => CapabilityInfo::limited(format!("目录不可读（需要管理员权限或不存在）: {e}")),
        };
        let slice = &files[before..];
        categories.push(CleanupCategory {
            id: root.id.to_string(),
            label: root.label.to_string(),
            root: root.path.to_string_lossy().to_string(),
            file_count: slice.len(),
            total_bytes: slice.iter().map(|f| f.size_bytes).sum(),
            capability: cap,
        });
    }
    let total_bytes = files.iter().map(|f| f.size_bytes).sum();
    CleanupPreview {
        collected_at: Utc::now().to_rfc3339(),
        categories,
        total_files: files.len(),
        total_bytes,
        files,
        skipped: skipped.into_iter().take(100).collect(),
    }
}

pub fn selection_digest(paths: &[String]) -> String {
    let mut sorted = paths.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut hasher = Sha256::new();
    for p in sorted {
        hasher.update(p.as_bytes());
        hasher.update([0u8]);
    }
    hasher.finalize()[..16].iter().map(|b| format!("{b:02x}")).collect()
}

pub fn execute_cleanup(data_dir: &Path, paths: &[String]) -> AppResult<CleanupResult> {
    if paths.is_empty() {
        return Err(AppError::InvalidArg("未选择任何待清理文件".into()));
    }
    if paths.len() > MAX_FILES {
        return Err(AppError::InvalidArg("单次清理文件数量超过上限".into()));
    }
    let roots = cleanup_roots(data_dir);
    let now_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let mut removed_files = 0usize;
    let mut freed_bytes = 0u64;
    let mut skipped = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in paths {
        let path = PathBuf::from(raw);
        if !seen.insert(normalized(&path)) {
            continue;
        }
        if let Err(reason) = classify_cleanup_target(&path, &roots, MIN_FILE_AGE_SECS, now_epoch) {
            skipped.push(format!("{}: {}", path.display(), reason));
            continue;
        }
        let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        match fs::remove_file(&path) {
            Ok(()) => {
                removed_files += 1;
                freed_bytes += size;
            }
            Err(e) => skipped.push(format!("{}: 删除失败（占用或无权限）: {e}", path.display())),
        }
    }
    Ok(CleanupResult {
        removed_files,
        freed_bytes,
        skipped: skipped.clone(),
        audit_detail: format!(
            "removed={removed_files}, freed_bytes={freed_bytes}, skipped={}, reasons={}",
            skipped.len(),
            skipped.iter().take(10).cloned().collect::<Vec<_>>().join(" | ")
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root_for_test() -> (PathBuf, Vec<CleanupRoot>) {
        let base = std::env::temp_dir().join(format!("lg-cleanup-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&base);
        let root = CleanupRoot { id: "user_temp", label: "test", path: fs::canonicalize(&base).unwrap(), recursive: true };
        (base, vec![root])
    }

    #[test]
    fn rejects_system_critical_and_traversal_paths() {
        let (_base, roots) = root_for_test();
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let sys32 = PathBuf::from(sys).join("System32").join("cmd.exe");
        assert!(classify_cleanup_target(&sys32, &roots, 0, u64::MAX).is_err());
        let traversal = roots[0].path.join("..").join("..").join("Windows").join("win.ini");
        assert!(classify_cleanup_target(&traversal, &roots, 0, u64::MAX).is_err());
        assert!(classify_cleanup_target(&roots[0].path, &roots, 0, u64::MAX).is_err());
        assert!(classify_cleanup_target(Path::new(r"C:\outside\file.tmp"), &roots, 0, u64::MAX).is_err());
    }

    #[test]
    fn skips_recent_files_and_accepts_old_temp_file() {
        let (base, roots) = root_for_test();
        let old = base.join("old.tmp");
        let fresh = base.join("fresh.tmp");
        fs::write(&old, b"old").unwrap();
        fs::write(&fresh, b"new").unwrap();
        filetime_set_old(&old, 7200);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        assert!(classify_cleanup_target(&old, &roots, MIN_FILE_AGE_SECS, now).is_ok());
        assert!(classify_cleanup_target(&fresh, &roots, MIN_FILE_AGE_SECS, now).is_err());
        // 异常的时间戳不得绕过 10 分钟安全窗口
        assert!(classify_cleanup_target(&fresh, &roots, MIN_FILE_AGE_SECS, u64::MAX).is_err());
        let _ = fs::remove_file(&old);
        let _ = fs::remove_file(&fresh);
    }

    #[cfg(windows)]
    fn filetime_set_old(path: &Path, secs_ago: u64) {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows::{
            Win32::{
                Foundation::{FILETIME, HANDLE},
                Storage::FileSystem::{SetFileTime, FILE_WRITE_ATTRIBUTES},
            },
        };
        let mut opts = fs::OpenOptions::new();
        opts.write(true).custom_flags(FILE_WRITE_ATTRIBUTES.0);
        let file = opts.open(path).unwrap();
        let handle = HANDLE(file.as_raw_handle() as *mut std::ffi::c_void);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() - secs_ago;
        let ticks = (now + 11_644_473_600) * 10_000_000;
        let ft = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
        unsafe { let _ = SetFileTime(handle, None, None, Some(&ft)); }
    }

    #[cfg(not(windows))]
    fn filetime_set_old(_path: &Path, _secs_ago: u64) {}
}
