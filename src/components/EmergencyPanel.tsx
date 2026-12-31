import { useCallback, useEffect, useState } from 'react';
import { Copy, ExternalLink, FileCheck2, ShieldBan, X } from 'lucide-react';
import { api } from '../api/tauri';
import type { ConfirmToken, FirewallBlocksResponse, SignatureInfo } from '../types';
import { ConfirmDialog } from './ConfirmDialog';
import { CapabilityNotice } from './Badges';

interface Props {
  pid: number | null;
  name: string;
  path: string | null;
  onClose: () => void;
  onDone?: (message: string) => void;
}

type PendingAction =
  | { kind: 'terminate'; action: string; target: string }
  | { kind: 'suspend' | 'resume'; action: string; target: string }
  | { kind: 'block'; action: string; target: string }
  | { kind: 'unblock'; action: string; target: string };

export function EmergencyPanel({ pid, name, path, onClose, onDone }: Props) {
  const [sig, setSig] = useState<SignatureInfo | null>(null);
  const [hash, setHash] = useState<string | null>(null);
  const [blocks, setBlocks] = useState<FirewallBlocksResponse | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState<PendingAction | null>(null);

  const load = useCallback(async () => {
    try { setBlocks(await api.listFirewallBlocks()); } catch (e) { setError(String(e)); }
  }, []);
  useEffect(() => { void load(); }, [load]);

  function report(msg: string) {
    setMessage(msg);
    onDone?.(msg);
  }

  async function openDir() {
    if (!path) { setError('无进程路径，无法打开所在目录'); return; }
    try { report(`已打开目录：${await api.openInExplorer(path)}`); } catch (e) { setError(String(e)); }
  }

  async function verifySig() {
    if (!path) { setError('无进程路径，无法校验签名'); return; }
    try { setSig(await api.verifyProcessSignature(path)); } catch (e) { setError(String(e)); }
  }

  async function copyHash() {
    if (!path) { setError('无进程路径，无法计算 SHA-256'); return; }
    try {
      const res = await api.hashFile(path, null);
      setHash(res.sha256);
      await navigator.clipboard.writeText(res.sha256);
      report('文件 SHA-256 已复制到剪贴板');
    } catch (e) { setError(String(e)); }
  }

  function requestToken(p: PendingAction): () => Promise<ConfirmToken> {
    return () => api.requestEmergencyToken(p.action, p.target);
  }

  async function confirmAction(token: ConfirmToken) {
    if (!pending) return;
    const targetPid = pid ?? 0;
    let msg = '';
    switch (pending.kind) {
      case 'terminate':
      case 'suspend':
      case 'resume':
        if (targetPid <= 0) {
          setError('缺少有效 PID，无法执行进程处置；可使用程序路径创建防火墙出站阻断');
          return;
        }
        if (pending.kind === 'terminate') msg = await api.terminateProcess(targetPid, token.token);
        else if (pending.kind === 'suspend') msg = await api.suspendProcess(targetPid, token.token);
        else msg = await api.resumeProcess(targetPid, token.token);
        break;
      case 'block': msg = await api.firewallBlockProgram(pending.target, token.token); break;
      case 'unblock': msg = await api.firewallUnblockProgram(pending.target, token.token); break;
    }
    report(msg);
    await load();
    onClose();
  }

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-slate-950/40" onClick={onClose}>
      <div className="h-full w-full max-w-md overflow-y-auto bg-white p-5 shadow-2xl dark:bg-slate-900" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-start justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold">应急处置面板</h2>
            <p className="muted text-xs">{name}{pid ? ` · PID ${pid}` : ''}</p>
          </div>
          <button onClick={onClose} className="rounded p-1 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"><X size={16} /></button>
        </div>
        <div className="mt-3 break-all rounded-lg bg-slate-50 p-2.5 font-mono text-[11px] text-slate-600 dark:bg-slate-800/60 dark:text-slate-300">
          {path ?? '无法读取进程路径（可能受权限限制）'}
        </div>
        {error && <div className="mt-3 rounded border border-rose-300 p-2 text-xs text-rose-700 dark:border-rose-800 dark:text-rose-400">{error}</div>}
        {message && <div className="mt-3 rounded border border-sky-300 p-2 text-xs text-sky-700 dark:border-sky-800 dark:text-sky-400">{message}</div>}

        <div className="mt-4 space-y-2">
          <div className="panel-title">只读核查</div>
          <div className="grid grid-cols-1 gap-2">
            <button onClick={() => void openDir()} className="flex items-center gap-2 rounded-md border border-slate-200 px-3 py-2 text-xs hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-800">
              <ExternalLink size={14} /> 打开所在目录
            </button>
            <button onClick={() => void verifySig()} className="flex items-center gap-2 rounded-md border border-slate-200 px-3 py-2 text-xs hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-800">
              <FileCheck2 size={14} /> 校验数字签名
            </button>
            <button onClick={() => void copyHash()} className="flex items-center gap-2 rounded-md border border-slate-200 px-3 py-2 text-xs hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-800">
              <Copy size={14} /> 计算并复制文件 SHA-256
            </button>
          </div>
          {sig && <div className="rounded-lg bg-slate-50 p-2.5 text-xs dark:bg-slate-800/60">
            签名：<strong>{sig.signed === true ? '已签名' : sig.signed === false ? '未签名' : '无法判定'}</strong>
            {sig.signer && <> · 颁发者 {sig.signer}</>}
            <div className="muted mt-1">{sig.method}</div>
          </div>}
          {hash && <div className="break-all rounded-lg bg-slate-50 p-2.5 font-mono text-[11px] dark:bg-slate-800/60">{hash}</div>}
        </div>

        <div className="mt-5 space-y-2">
          <div className="panel-title">高危处置（二次确认 + 审计）</div>
          {pid && pid > 0 && (
            <>
              <button onClick={() => setPending({ kind: 'suspend', action: 'suspend_process', target: pid.toString() })}
                className="w-full rounded-md border border-amber-300 px-3 py-2 text-xs text-amber-800 hover:bg-amber-50 dark:border-amber-800 dark:text-amber-300 dark:hover:bg-amber-500/10">
                挂起进程
              </button>
              <button onClick={() => setPending({ kind: 'resume', action: 'resume_process', target: pid.toString() })}
                className="w-full rounded-md border border-amber-300 px-3 py-2 text-xs text-amber-800 hover:bg-amber-50 dark:border-amber-800 dark:text-amber-300 dark:hover:bg-amber-500/10">
                恢复进程
              </button>
              <button onClick={() => setPending({ kind: 'terminate', action: 'terminate_process', target: pid.toString() })}
                className="w-full rounded-md bg-rose-600 px-3 py-2 text-xs text-white hover:bg-rose-700">
                结束进程
              </button>
            </>
          )}
          <button disabled={!path}
            onClick={() => path && setPending({ kind: 'block', action: 'firewall_block', target: path })}
            className="flex w-full items-center justify-center gap-1.5 rounded-md border border-rose-300 px-3 py-2 text-xs text-rose-700 hover:bg-rose-50 disabled:opacity-40 dark:border-rose-800 dark:text-rose-400 dark:hover:bg-rose-500/10">
            <ShieldBan size={14} /> 创建临时出站阻断（需管理员）
          </button>
        </div>

        <div className="mt-5 space-y-2">
          <div className="panel-title">临时防火墙阻断规则（LocalGuard_Block_）</div>
          {blocks && <CapabilityNotice info={blocks.capability} />}
          {blocks && blocks.rules.length === 0 && <div className="muted text-xs">当前无临时阻断规则</div>}
          {blocks?.rules.map((r) => (
            <div key={r.name} className="rounded-md border border-slate-200 p-2 text-[11px] dark:border-slate-700">
              <div className="break-all font-mono">{r.name}</div>
              {r.program && <div className="muted mt-0.5 break-all">{r.program}</div>}
              <button onClick={() => setPending({ kind: 'unblock', action: 'firewall_unblock', target: r.name })}
                className="mt-1.5 rounded border border-rose-200 px-2 py-1 text-[11px] text-rose-700 dark:border-rose-800 dark:text-rose-400">
                撤销此规则
              </button>
            </div>
          ))}
        </div>
      </div>

      {pending && (
        <ConfirmDialog
          title={`高危操作确认 · ${pending.action}`}
          requestToken={requestToken(pending)}
          onConfirm={confirmAction}
          onCancel={() => setPending(null)}
        />
      )}
    </div>
  );
}
