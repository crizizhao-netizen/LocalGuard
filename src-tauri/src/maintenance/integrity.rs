use std::{
    fs,
    path::{Path, PathBuf},
};

use chrono::Utc;

use crate::{
    config,
    error::{AppError, AppResult},
    types::{CapabilityInfo, DuplicateGroup, FileScanResult, HashResult, LargeFileItem},
};

const MAX_SCAN_FILES: usize = 8000;
const MAX_SCAN_DEPTH: usize = 5;
const MIN_DUPLICATE_BYTES: u64 = 4096;

pub fn hash_file(path: &Path, expected: Option<&str>) -> AppResult<HashResult> {
    if !path.exists() || !path.is_file() {
        return Err(AppError::InvalidArg("目标文件不存在或不是普通文件".into()));
    }
    let sha = config::sha256_file(path)?;
    let matched = expected.map(|e| sha.eq_ignore_ascii_case(e.trim()));
    Ok(HashResult {
        path: path.to_string_lossy().to_string(),
        sha256: sha,
        expected: expected.map(|s| s.trim().to_string()),
        matched,
    })
}

/// 纯函数：按「大小预筛 + SHA-256 精确匹配」聚合重复文件。
pub fn group_duplicates(entries: Vec<(String, u64, String)>) -> Vec<DuplicateGroup> {
    let mut by_size: std::collections::HashMap<u64, Vec<(String, String)>> = std::collections::HashMap::new();
    for (path, size, sha) in entries {
        if size >= MIN_DUPLICATE_BYTES {
            by_size.entry(size).or_default().push((path, sha));
        }
    }
    let mut groups = Vec::new();
    for (size, items) in by_size {
        if items.len() < 2 {
            continue;
        }
        let mut by_hash: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
        for (path, sha) in items {
            by_hash.entry(sha.clone()).or_default().push(path);
        }
        for (sha, mut files) in by_hash {
            if files.len() >= 2 {
                files.sort();
                groups.push(DuplicateGroup { sha256: sha, size_bytes: size, files });
            }
        }
    }
    groups.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    groups
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
}

pub fn scan_directory(root: &Path, min_large_bytes: u64) -> AppResult<FileScanResult> {
    let root = if root.exists() {
        fs::canonicalize(root)?
    } else {
        return Err(AppError::InvalidArg("扫描目录不存在".into()));
    };
    if config::is_system_critical(&root) {
        return Ok(FileScanResult {
            root: root.to_string_lossy().to_string(),
            scanned_files: 0,
            min_large_bytes,
            large_files: vec![],
            duplicate_groups: vec![],
            capability: CapabilityInfo::unsupported("出于安全考虑，禁止扫描 Windows/System32 等系统关键目录"),
        });
    }
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];
    let mut files: Vec<(String, u64, String)> = Vec::new();
    let mut large = Vec::new();
    let mut skipped = 0usize;
    let mut limited_reason: Option<String> = None;

    while let Some((dir, depth)) = stack.pop() {
        if files.len() >= MAX_SCAN_FILES || depth > MAX_SCAN_DEPTH {
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                skipped += 1;
                if limited_reason.is_none() {
                    limited_reason = Some(format!("部分目录不可读（需要管理员权限或已占用）: {e}"));
                }
                continue;
            }
        };
        for entry in entries.flatten() {
            if files.len() >= MAX_SCAN_FILES {
                break;
            }
            let path = entry.path();
            if is_symlink(&path) {
                continue;
            }
            match entry.file_type() {
                Ok(ft) if ft.is_dir() => stack.push((path, depth + 1)),
                Ok(ft) if ft.is_file() => {
                    let Ok(meta) = fs::metadata(&path) else { continue };
                    let size = meta.len();
                    let modified = meta
                        .modified()
                        .ok()
                        .map(|t| chrono::DateTime::<Utc>::from(t).format("%Y-%m-%d %H:%M").to_string())
                        .unwrap_or_else(|| "未知".into());
                    let p = path.to_string_lossy().to_string();
                    if size >= min_large_bytes {
                        large.push(LargeFileItem { path: p.clone(), size_bytes: size, modified });
                    }
                    // 大小预筛：只计算可能重复（同大小 >=2）文件的 SHA-256
                    files.push((p, size, String::new()));
                }
                _ => {}
            }
        }
    }

    let mut by_size: std::collections::HashMap<u64, Vec<usize>> = std::collections::HashMap::new();
    for (i, (_, size, _)) in files.iter().enumerate() {
        if *size >= MIN_DUPLICATE_BYTES {
            by_size.entry(*size).or_default().push(i);
        }
    }
    let mut candidate_entries = Vec::new();
    for indices in by_size.values() {
        if indices.len() < 2 {
            continue;
        }
        for &i in indices {
            let (path, size, _) = &files[i];
            if let Ok(sha) = config::sha256_file(Path::new(path)) {
                candidate_entries.push((path.clone(), *size, sha));
            }
        }
    }
    let duplicate_groups = group_duplicates(candidate_entries);
    large.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    large.truncate(100);

    let cap = match limited_reason {
        Some(reason) => CapabilityInfo::limited(format!("{reason}；已扫描 {} 个文件，跳过 {} 个目录", files.len(), skipped)),
        None => CapabilityInfo::full(),
    };
    Ok(FileScanResult {
        root: root.to_string_lossy().to_string(),
        scanned_files: files.len(),
        min_large_bytes,
        large_files: large,
        duplicate_groups,
        capability: cap,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_duplicates_by_size_then_sha256() {
        let entries = vec![
            (r"C:\a.bin".into(), 5000, "aaa".into()),
            (r"C:\b.bin".into(), 5000, "aaa".into()),
            (r"C:\c.bin".into(), 5000, "bbb".into()),
            (r"C:\small.bin".into(), 10, "aaa".into()),
            (r"C:\d.bin".into(), 9000, "ccc".into()),
        ];
        let groups = group_duplicates(entries);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].sha256, "aaa");
        assert_eq!(groups[0].files.len(), 2);
    }

    #[test]
    fn hashes_real_file_and_compares_expected() {
        let path = std::env::temp_dir().join(format!("lg-hash-test-{}.txt", std::process::id()));
        fs::write(&path, b"localguard-hash-test").unwrap();
        let ok = hash_file(&path, None).unwrap();
        assert_eq!(ok.sha256.len(), 64);
        assert_eq!(hash_file(&path, Some(&ok.sha256)).unwrap().matched, Some(true));
        assert_eq!(hash_file(&path, Some("0000")).unwrap().matched, Some(false));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn scan_finds_real_duplicates_and_large_files() {
        let dir = std::env::temp_dir().join(format!("lg-scan-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let payload = vec![0x42u8; 5000];
        fs::write(dir.join("a.bin"), &payload).unwrap();
        fs::write(dir.join("b.bin"), &payload).unwrap();
        fs::write(dir.join("c.bin"), vec![0x43u8; 5000]).unwrap();
        let res = scan_directory(&dir, 4000).unwrap();
        assert_eq!(res.scanned_files, 3);
        assert_eq!(res.large_files.len(), 3);
        assert_eq!(res.duplicate_groups.len(), 1);
        assert_eq!(res.duplicate_groups[0].files.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_rejects_system_critical_directory() {
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let res = scan_directory(Path::new(&sys), 1024).unwrap();
        assert_eq!(res.capability.status, crate::types::CapabilityStatus::Unsupported);
        assert!(res.large_files.is_empty());
    }
}
