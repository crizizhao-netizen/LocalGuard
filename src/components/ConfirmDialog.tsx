import { useEffect, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import type { ConfirmToken } from '../types';

interface Props {
  title: string;
  requestToken: () => Promise<ConfirmToken>;
  onConfirm: (token: ConfirmToken) => Promise<void>;
  onCancel: () => void;
}

/** 高危操作统一二次确认：展示影响与回滚说明、Rust 侧一次性令牌，勾选后才允许提交。 */
export function ConfirmDialog({ title, requestToken, onConfirm, onCancel }: Props) {
  const [token, setToken] = useState<ConfirmToken | null>(null);
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    requestToken()
      .then((t) => { if (alive) setToken(t); })
      .catch((e) => { if (alive) setError(String(e)); });
    return () => { alive = false; };
  }, [requestToken]);

  async function submit() {
    if (!token || !ack) return;
    setBusy(true);
    setError(null);
    try {
      await onConfirm(token);
      onCancel();
    } catch (e) {
      setError(String(e));
      // 令牌一次性：失败后重新签发，避免用户卡在失效令牌上
      try { setToken(await requestToken()); setAck(false); } catch { /* 原错误已显示 */ }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4" onClick={onCancel}>
      <div className="panel w-full max-w-lg bg-white p-5 shadow-xl dark:bg-slate-900" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center gap-2 text-base font-semibold text-rose-700 dark:text-rose-400">
          <ShieldAlert size={18} /> {title}
        </div>
        {error && <div className="mt-3 rounded-md border border-rose-300 bg-rose-50 p-2 text-xs text-rose-700 dark:border-rose-800 dark:bg-rose-500/10 dark:text-rose-300">{error}</div>}
        {!token && !error && <p className="mt-3 text-xs text-slate-500">正在生成一次性确认令牌…</p>}
        {token && (
          <>
            <div className="mt-3 space-y-2 text-xs">
              <div className="rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-rose-800 dark:border-rose-900 dark:bg-rose-500/10 dark:text-rose-300">
                <strong>操作影响：</strong>{token.impact}
              </div>
              <div className="rounded-lg border border-amber-200 bg-amber-50 p-2.5 text-amber-800 dark:border-amber-900 dark:bg-amber-500/10 dark:text-amber-300">
                <strong>回滚提示：</strong>{token.rollback}
              </div>
              <div className="muted break-all font-mono text-[11px]">
                令牌 {token.token.slice(0, 12)}… · 目标 {token.target} · 有效期至 {new Date(token.expires_at * 1000).toLocaleTimeString('zh-CN', { hour12: false })}
              </div>
            </div>
            <label className="mt-4 flex items-center gap-2 text-xs text-slate-700 dark:text-slate-200">
              <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
              我已阅读上述影响与回滚说明，确认执行该操作
            </label>
          </>
        )}
        <div className="mt-4 flex justify-end gap-2">
          <button onClick={onCancel} className="rounded-md border border-slate-200 px-3 py-1.5 text-xs dark:border-slate-700">取消</button>
          <button disabled={!token || !ack || busy}
            onClick={() => void submit()}
            className="rounded-md bg-rose-600 px-3 py-1.5 text-xs text-white hover:bg-rose-700 disabled:opacity-40">
            {busy ? '执行中…' : '确认执行'}
          </button>
        </div>
      </div>
    </div>
  );
}
