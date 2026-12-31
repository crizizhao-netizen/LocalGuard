use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use chrono::Utc;
use parking_lot::Mutex;
use rusqlite::OptionalExtension;
use sha2::{Digest, Sha256};

use crate::{
    error::{AppError, AppResult},
    types::{AuditLogItem, ConfirmToken},
};

const TOKEN_TTL_SECS: i64 = 180;

#[derive(Default)]
pub struct TokenStore {
    seq: AtomicU64,
    tokens: Mutex<HashMap<String, (String, String, i64)>>,
}

impl TokenStore {
    pub fn issue(&self, action: &str, target: &str, impact: &str, rollback: &str) -> AppResult<ConfirmToken> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let now = Utc::now().timestamp();
        let entropy = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut hasher = Sha256::new();
        hasher.update(format!(
            "localguard-confirm|{}|{}|{}|{}|{}|{}",
            std::process::id(),
            seq,
            entropy,
            now,
            action,
            target
        ));
        let digest = hasher.finalize();
        let token = digest[..24].iter().map(|b| format!("{b:02x}")).collect::<String>();
        let expires_at = now + TOKEN_TTL_SECS;
        {
            let mut store = self.tokens.lock();
            store.retain(|_, (_, _, exp)| *exp > now);
            store.insert(token.clone(), (action.to_string(), target.to_string(), expires_at));
        }
        Ok(ConfirmToken {
            token,
            action: action.to_string(),
            target: target.to_string(),
            expires_at,
            impact: impact.to_string(),
            rollback: rollback.to_string(),
        })
    }

    /// 一次性校验：动作、目标、有效期必须完全匹配，成功后立即失效。
    pub fn verify(&self, token: &str, action: &str, target: &str) -> AppResult<()> {
        let now = Utc::now().timestamp();
        let mut store = self.tokens.lock();
        store.retain(|_, (_, _, exp)| *exp > now);
        let entry = store.get(token).cloned();
        match entry {
            Some((act, tgt, exp)) if act == action && tgt == target && exp > now => {
                store.remove(token);
                Ok(())
            }
            Some(_) => Err(AppError::InvalidArg("确认令牌与操作或目标不匹配".into())),
            None => Err(AppError::InvalidArg("确认令牌无效或已过期，请重新确认".into())),
        }
    }
}

/// 统一写审计：高危操作无论成功或失败均落库。
pub fn audit(
    conn: &rusqlite::Connection,
    action: &str,
    target: &str,
    result: &str,
    detail: Option<&str>,
) -> AppResult<()> {
    let operator = crate::platform::current()
        .identity()
        .map(|i| i.username)
        .unwrap_or_else(|_| "unknown".into());
    crate::db::insert_audit(conn, action, target, &operator, result, detail)
}

pub fn last_audit_detail_for(conn: &rusqlite::Connection, action: &str, target: &str) -> AppResult<Option<AuditLogItem>> {
    let mut stmt = conn.prepare(
        "SELECT id, ts, action, target, operator, result, detail
         FROM audit_log WHERE action = ?1 AND target = ?2 AND result IN ('success', 'partial')
         ORDER BY id DESC LIMIT 1",
    )?;
    let item = stmt
        .query_row(rusqlite::params![action, target], |r| {
            Ok(AuditLogItem {
                id: r.get(0)?,
                ts: r.get(1)?,
                action: r.get(2)?,
                target: r.get(3)?,
                operator: r.get(4)?,
                result: r.get(5)?,
                detail: r.get(6)?,
            })
        })
        .optional()?;
    Ok(item)
}

/// 危险操作影响与回滚说明生成（供前端二次确认展示）。
pub fn impact_and_rollback(action: &str, target: &str) -> (String, String) {
    match action {
        "cleanup_files" => (
            format!("将永久删除 {} 中选中的文件，无法撤销；正在占用或无权限的文件将自动跳过。", target),
            "无自动回滚；清理前会保存逐文件清单到操作审计（audit_log）。".into(),
        ),
        "secure_delete" => (
            format!("将对 {} 执行 3 遍覆写后永久删除，不可恢复。", target),
            "无回滚；仅限非系统关键目录且非 LocalGuard 运行文件。".into(),
        ),
        "clear_all_history" => (
            "将清空 LocalGuard 的全部历史指标、连接、告警与维护记录（不含本地配置与离线规则）。".into(),
            "无回滚；可先从「备份与恢复」创建数据库快照。".into(),
        ),
        "restore_backup" => (
            format!("将用备份 {} 覆盖当前数据库；覆盖前会自动保存一份当前数据库副本。", target),
            "覆盖前副本保存在 backups/pre_restore_*，恢复后需重启软件生效。".into(),
        ),
        "disable_startup" | "enable_startup" => (
            format!("将修改启动项 {} 的启用状态，可能改变开机自启行为。", target),
            "原值/原文件名已写入 audit_log.detail，可在「启动项与基线」一键回滚。".into(),
        ),
        "terminate_process" => (
            format!("将强制结束进程 {}，未保存的数据会丢失。", target),
            "不可回滚；如需继续运行请由用户自行重新启动程序。".into(),
        ),
        "suspend_process" | "resume_process" => (
            format!("将改变进程 {} 的运行状态。", target),
            "可调用相反的挂起/恢复操作还原。".into(),
        ),
        "firewall_block" => (
            format!("将创建 Windows 防火墙出站阻断规则 LocalGuard_Block_* 以阻止 {} 出站。", target),
            "可在「应急处置 → 防火墙阻断规则」中撤销同名 LocalGuard_Block_* 规则。".into(),
        ),
        "firewall_unblock" => (
            format!("将删除临时出站阻断规则 {}，恢复该程序网络访问。", target),
            "可重新添加阻断规则恢复拦截。".into(),
        ),
        "delete_baseline" => (
            format!("将删除历史基线快照 {}，不影响当前系统状态。", target),
            "无回滚；可重新保存新的基线快照。".into(),
        ),
        _ => (
            format!("将执行高危操作 {}（目标：{}）。", action, target),
            "操作详情会写入 audit_log，请核对后再执行。".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use rusqlite::Connection;

    #[test]
    fn token_verifies_action_target_expiry_and_single_use() {
        let store = TokenStore::default();
        let t = store.issue("terminate_process", "1234", "impact", "rollback").unwrap();
        assert!(t.token.len() >= 32);
        assert!(t.expires_at > Utc::now().timestamp());
        assert!(store.verify(&t.token, "terminate_process", "9999").is_err());
        assert!(store.verify(&t.token, "suspend_process", "1234").is_err());
        assert!(store.verify(&t.token, "terminate_process", "1234").is_ok());
        assert!(store.verify(&t.token, "terminate_process", "1234").is_err(), "令牌必须一次性");
    }

    #[test]
    fn expired_token_is_rejected() {
        let store = TokenStore::default();
        let t = store.issue("cleanup_files", "temp", "impact", "rollback").unwrap();
        store.tokens.lock().insert(t.token.clone(), ("cleanup_files".into(), "temp".into(), Utc::now().timestamp() - 1));
        assert!(store.verify(&t.token, "cleanup_files", "temp").is_err());
    }

    #[test]
    fn audit_writes_and_reads_back() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("db/schema.sql")).unwrap();
        audit(&conn, "test_action", "C:\\tmp\\a.txt", "success", Some("detail")).unwrap();
        let last = last_audit_detail_for(&conn, "test_action", "C:\\tmp\\a.txt").unwrap().unwrap();
        assert_eq!(last.result, "success");
        assert_eq!(last.detail.as_deref(), Some("detail"));
    }
}
