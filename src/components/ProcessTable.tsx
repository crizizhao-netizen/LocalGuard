import { useMemo, useState } from 'react';
import { Search, ShieldCheck, X } from 'lucide-react';
import { api } from '../api/tauri';
import type { ProcessInfo, SignatureInfo } from '../types';
import { formatBytes, formatRate, formatUptime } from '../hooks/format';
import { EmergencyPanel } from './EmergencyPanel';

type SortKey = 'cpu' | 'mem' | 'read' | 'write' | 'runtime' | 'name';

interface Props {
  processes: ProcessInfo[];
  compact?: boolean;
  collectedAt?: string;
}

function signatureLabel(signed: boolean | null, signer: string | null) {
  if (signed === true) {
    return <span className="chip-normal" title={signer ?? undefined}>已签名</span>;
  }
  if (signed === false) {
    return <span className="chip-danger" title={signer ?? '无有效数字签名'}>无签名</span>;
  }
  return <span className="chip-info">未校验</span>;
}

export function ProcessTable({ processes, compact = false, collectedAt }: Props) {
  const [sortKey, setSortKey] = useState<SortKey>('cpu');
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<ProcessInfo | null>(null);
  const [emergencyTarget, setEmergencyTarget] = useState<ProcessInfo | null>(null);
  const [sigOverrides, setSigOverrides] = useState<Record<string, SignatureInfo>>({});
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  const enriched = useMemo(
    () =>
      processes.map((p) => {
        const sig = p.path ? sigOverrides[p.path] : undefined;
        return sig ? { ...p, signed: sig.signed, signer: sig.signer } : p;
      }),
    [processes, sigOverrides],
  );

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    const filtered = q
      ? enriched.filter(
          (p) =>
            p.name.toLowerCase().includes(q) ||
            String(p.pid).includes(q) ||
            (p.path ?? '').toLowerCase().includes(q),
        )
      : enriched;
    const sorted = [...filtered];
    sorted.sort((a, b) => {
      switch (sortKey) {
        case 'cpu': return b.cpu_pct - a.cpu_pct;
        case 'mem': return b.mem_bytes - a.mem_bytes;
        case 'read': return b.disk_read_bytes_per_sec - a.disk_read_bytes_per_sec;
        case 'write': return b.disk_write_bytes_per_sec - a.disk_write_bytes_per_sec;
        case 'runtime': return b.run_time_secs - a.run_time_secs;
        case 'name': return a.name.localeCompare(b.name);
      }
    });
    return compact ? sorted.slice(0, 5) : sorted.slice(0, 150);
  }, [enriched, query, sortKey, compact]);

  async function verifySignature(p: ProcessInfo) {
    if (!p.path) return;
    setVerifying(true);
    setVerifyError(null);
    try {
      const info = await api.verifyProcessSignature(p.path);
      setSigOverrides((prev) => ({ ...prev, [p.path!]: info }));
      setSelected((prev) =>
        prev && prev.pid === p.pid ? { ...prev, signed: info.signed, signer: info.signer } : prev,
      );
    } catch (e) {
      setVerifyError(String(e));
    } finally {
      setVerifying(false);
    }
  }

  const sortButton = (key: SortKey, label: string) => (
    <button
      className={sortKey === key ? 'font-medium text-sky-600 dark:text-sky-400' : ''}
      onClick={() => setSortKey(key)}
    >
      {label}
    </button>
  );

  return (
    <div className="panel overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/80 px-4 py-3 dark:border-slate-800">
        <div className="panel-title">{compact ? '高占用进程（Top 5）' : '进程列表'}</div>
        <div className="flex items-center gap-3">
          {!compact && (
            <label className="flex items-center gap-1.5 rounded-md border border-slate-200 bg-slate-50 px-2 py-1 dark:border-slate-700 dark:bg-slate-800">
              <Search size={13} className="text-slate-400" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="搜索进程 / PID / 路径"
                className="w-48 bg-transparent text-xs outline-none placeholder:text-slate-400"
              />
            </label>
          )}
          <span className="muted">{visible.length} / {enriched.length} 项</span>
        </div>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200/80 text-slate-500 dark:border-slate-800 dark:text-slate-400">
            <tr>
              <th className="px-4 py-2 font-normal">{sortButton('name', '进程')}</th>
              <th className="px-3 py-2 font-normal">{sortButton('cpu', 'CPU')}</th>
              <th className="px-3 py-2 font-normal">{sortButton('mem', '内存')}</th>
              {!compact && <th className="px-3 py-2 font-normal">{sortButton('read', '磁盘读')}</th>}
              {!compact && <th className="px-3 py-2 font-normal">{sortButton('write', '磁盘写')}</th>}
              {!compact && <th className="px-3 py-2 font-normal">{sortButton('runtime', '运行时长')}</th>}
              <th className="px-3 py-2 font-normal">签名</th>
              <th className="px-3 py-2 font-normal">操作</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
            {visible.map((p) => (
              <tr key={p.pid} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                <td className="px-4 py-2">
                  <div className="font-medium text-slate-800 dark:text-slate-100">{p.name}</div>
                  <div className="text-[11px] text-slate-400">PID {p.pid}{p.parent_pid ? ` · 父 ${p.parent_pid}` : ''}</div>
                </td>
                <td className="px-3 py-2 tabular-nums">{p.cpu_pct.toFixed(1)}%</td>
                <td className="px-3 py-2 tabular-nums">{formatBytes(p.mem_bytes)}</td>
                {!compact && <td className="px-3 py-2 tabular-nums">{formatRate(p.disk_read_bytes_per_sec)}</td>}
                {!compact && <td className="px-3 py-2 tabular-nums">{formatRate(p.disk_write_bytes_per_sec)}</td>}
                {!compact && <td className="px-3 py-2 tabular-nums">{formatUptime(p.run_time_secs)}</td>}
                <td className="px-3 py-2">{signatureLabel(p.signed, p.signer)}</td>
                <td className="px-3 py-2">
                  <button className="text-sky-600 hover:underline dark:text-sky-400" onClick={() => setSelected(p)}>
                    详情
                  </button>
                </td>
              </tr>
            ))}
            {visible.length === 0 && (
              <tr><td colSpan={compact ? 6 : 8} className="px-4 py-8 text-center text-slate-400">无匹配进程</td></tr>
            )}
          </tbody>
        </table>
      </div>
      {collectedAt && !compact && (
        <div className="border-t border-slate-200/80 px-4 py-2 muted dark:border-slate-800">
          采集时间：{new Date(collectedAt).toLocaleString('zh-CN', { hour12: false })} · 进程级网络流量需管理员权限，阶段 2 将提供外联关联
        </div>
      )}

      {selected && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4" onClick={() => setSelected(null)}>
          <div
            className="panel w-full max-w-2xl bg-white p-5 shadow-xl dark:bg-slate-900"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-4 flex items-center justify-between">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">{selected.name}</h3>
                <p className="muted">PID {selected.pid} · 状态 {selected.status}</p>
              </div>
              <button onClick={() => setSelected(null)} className="rounded p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800">
                <X size={18} />
              </button>
            </div>
            <dl className="grid grid-cols-[110px_1fr] gap-y-2 text-xs">
              <dt className="text-slate-500 dark:text-slate-400">可执行路径</dt>
              <dd className="break-all font-mono text-slate-800 dark:text-slate-200">{selected.path ?? '系统权限不足，无法读取'}</dd>
              <dt className="text-slate-500 dark:text-slate-400">启动参数</dt>
              <dd className="break-all font-mono text-slate-800 dark:text-slate-200">{selected.cmdline || '（无）'}</dd>
              <dt className="text-slate-500 dark:text-slate-400">父进程 / 运行时长</dt>
              <dd>{selected.parent_pid ?? '—'} · {formatUptime(selected.run_time_secs)}</dd>
              <dt className="text-slate-500 dark:text-slate-400">资源占用</dt>
              <dd>CPU {selected.cpu_pct.toFixed(1)}% · 内存 {formatBytes(selected.mem_bytes)} · 磁盘读 {formatRate(selected.disk_read_bytes_per_sec)} / 写 {formatRate(selected.disk_write_bytes_per_sec)}</dd>
              <dt className="text-slate-500 dark:text-slate-400">数字签名</dt>
              <dd className="flex flex-wrap items-center gap-2">
                {signatureLabel(selected.signed, selected.signer)}
                {selected.signer && <span className="break-all text-slate-600 dark:text-slate-300">{selected.signer}</span>}
                {selected.path && (
                  <button
                    disabled={verifying}
                    onClick={() => verifySignature(selected)}
                    className="inline-flex items-center gap-1 rounded border border-slate-200 px-2 py-0.5 text-sky-600 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-sky-400 dark:hover:bg-slate-800"
                  >
                    <ShieldCheck size={12} /> {verifying ? '校验中…' : '校验签名'}
                  </button>
                )}
              </dd>
            </dl>
            {verifyError && <p className="mt-3 text-xs text-rose-600">{verifyError}</p>}
            <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
              <span className="text-[11px] text-slate-500 dark:text-slate-400">签名校验调用本机 Windows Authenticode 接口，不联网。</span>
              <button
                onClick={() => { setSelected(null); setEmergencyTarget(selected); }}
                className="rounded-md bg-rose-600 px-3 py-1.5 text-xs text-white hover:bg-rose-700"
              >
                打开应急处置面板
              </button>
            </div>
          </div>
        </div>
      )}
      {emergencyTarget && (
        <EmergencyPanel
          pid={emergencyTarget.pid}
          name={emergencyTarget.name}
          path={emergencyTarget.path ?? null}
          onClose={() => setEmergencyTarget(null)}
        />
      )}
    </div>
  );
}
