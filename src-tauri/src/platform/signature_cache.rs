use std::{
    collections::{HashMap, VecDeque},
    fs,
    path::Path,
    sync::Arc,
    time::SystemTime,
};

use once_cell::sync::Lazy;
use parking_lot::Mutex;

use crate::types::SignatureInfo;

const MAX_CACHE_ENTRIES: usize = 4096;

/// 归一化路径 + 文件大小 + 修改时间：内容未变化时直接复用上次 WinTrust 结果。
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct CacheKey {
    path: String,
    size: u64,
    mtime_nanos: u128,
}

#[derive(Default)]
struct SignatureCache {
    entries: HashMap<CacheKey, (Option<bool>, Option<String>)>,
    hits: u64,
    misses: u64,
}

static CACHE: Lazy<Mutex<SignatureCache>> = Lazy::new(|| Mutex::new(SignatureCache::default()));

impl SignatureCache {
    fn lookup(&mut self, key: &CacheKey) -> Option<(Option<bool>, Option<String>)> {
        if let Some(v) = self.entries.get(key).cloned() {
            self.hits += 1;
            return Some(v);
        }
        self.misses += 1;
        None
    }

    fn insert(&mut self, key: CacheKey, value: (Option<bool>, Option<String>)) {
        if self.entries.len() >= MAX_CACHE_ENTRIES {
            // 超出上限时清理一半旧条目，避免内存无限增长
            let keys: Vec<CacheKey> = self.entries.keys().take(MAX_CACHE_ENTRIES / 2).cloned().collect();
            for k in keys {
                self.entries.remove(&k);
            }
        }
        self.entries.insert(key, value);
    }
}

fn cache_key(path: &str) -> Option<CacheKey> {
    let p = Path::new(path);
    let meta = fs::metadata(p).ok()?;
    let mtime = meta
        .modified()
        .ok()?
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_nanos();
    let canonical = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    Some(CacheKey {
        path: crate::config::normalized_lower(&canonical),
        size: meta.len(),
        mtime_nanos: mtime,
    })
}

/// 带内存缓存的本地离线签名校验。
pub fn verify(path: &str) -> Option<SignatureInfo> {
    let key = cache_key(path);
    if let Some(ref k) = key {
        if let Some((signed, signer)) = CACHE.lock().lookup(k) {
            return Some(SignatureInfo {
                signed,
                signer,
                method: "WinTrust 离线校验（内存缓存）".into(),
            });
        }
    }
    let info = crate::platform::current().verify_signature(path);
    if let (Some(k), Some(ref i)) = (key, &info) {
        CACHE.lock().insert(k, (i.signed, i.signer.clone()));
    }
    info
}

/// 限流并发校验一批路径，返回「原始路径 → 签名结果」。并发上限受控，避免拉高 CPU。
pub fn verify_bounded(paths: &[String], max_workers: usize) -> HashMap<String, SignatureInfo> {
    let mut seen = std::collections::HashSet::new();
    let unique: Vec<String> = paths
        .iter()
        .filter(|p| !p.is_empty() && seen.insert(crate::config::normalized_lower(Path::new(p))))
        .cloned()
        .collect();
    if unique.is_empty() {
        return HashMap::new();
    }
    let workers = max_workers.clamp(1, 8).min(unique.len());
    let queue = Arc::new(Mutex::new(VecDeque::from(unique)));
    let results = Arc::new(Mutex::new(HashMap::new()));
    std::thread::scope(|s| {
        for _ in 0..workers {
            let queue = Arc::clone(&queue);
            let results = Arc::clone(&results);
            s.spawn(move || loop {
                let next = queue.lock().pop_front();
                let Some(p) = next else { break };
                if let Some(info) = verify(&p) {
                    results.lock().insert(p, info);
                }
            });
        }
    });
    let out = results.lock().clone();
    out
}

/// 缓存命中/未命中与条目数，供性能验证使用。
#[allow(dead_code)]
pub fn stats() -> (usize, u64, u64) {
    let c = CACHE.lock();
    (c.entries.len(), c.hits, c.misses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_reuses_result_for_same_file() {
        let path = std::env::temp_dir().join(format!("lg-sig-cache-{}.exe", std::process::id()));
        fs::write(&path, b"not a signed binary").unwrap();
        let p = path.to_string_lossy().to_string();
        let before = stats();
        let first = verify(&p);
        let second = verify(&p);
        let after = stats();
        assert_eq!(first.is_some(), second.is_some());
        assert!(after.1 - before.1 >= 1, "重复校验同一文件应命中缓存");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn bounded_verify_returns_real_results_without_panic() {
        let path = std::env::temp_dir().join(format!("lg-sig-bounded-{}.exe", std::process::id()));
        fs::write(&path, b"plain").unwrap();
        let p = path.to_string_lossy().to_string();
        let map = verify_bounded(&[p.clone(), p.clone(), String::new()], 3);
        assert!(map.contains_key(&p));
        assert!(map[&p].signed == Some(false) || map[&p].signed.is_none());
        let _ = fs::remove_file(&path);
    }
}
