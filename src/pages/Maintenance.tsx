import { useCallback, useEffect, useState } from 'react';
import { Download, FolderOpen, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { open as openDialog } from '@tauri-apps/plugin-dialog';
import { api } from '../api/tauri';
import type {
  BackupArchive, BackupVerifyResult, CleanupPreview, CleanupResult, ConfirmToken,
  FileScanResult, HashResult, MaintenanceCounts, SmartStatus,
} from '../types';
import { CapabilityNotice } from '../components/Badges';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { downloadText, formatBytes, formatDateTime } from '../hooks/format';

type Tab = 'cleanup' | 'backup' | 'integrity' | 'privacy';

export function Maintenance() {
  const [tab, setTab] = useState<Tab>('cleanup');
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // 清理
  const [preview, setPreview] = useState<CleanupPreview | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [cleanupResult, setCleanupResult] = useState<CleanupResult | null>(null);
  const [pendingCleanup, setPendingCleanup] = useState<string[] | null>(null);

  // 备份
  const [backups, setBackups] = useState<BackupArchive[]>([]);
  const [extraDirs, setExtraDirs] = useState<string[]>([]);
  const [verifyResult, setVerifyResult] = useState<BackupVerifyResult | null>(null);
  const [pendingRestore, setPendingRestore] = useState<string | null>(null);

  // 完整性
  const [hashPath, setHashPath] = useState('');
  const [hashExpected, setHashExpected] = useState('');
  const [hashResult, setHashResult] = useState<HashResult | null>(null);
  const [scanRoot, setScanRoot] = useState('');
  const [minLargeMb, setMinLargeMb] = useState(100);
  const [scanResult, setScanResult] = useState<FileScanResult | null>(null);
  const [smart, setSmart] = useState<SmartStatus | null>(null);

  // 隐私与报告
  const [counts, setCounts] = useState<MaintenanceCounts | null>(null);
  const [purgeDays, setPurgeDays] = useState(30);
  const [securePath, setSecurePath] = useState('');
  const [pendingClear, setPendingClear] = useState(false);
  const [pendingSecure, setPendingSecure] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [p, b, c, s] = await Promise.all([
        api.getCleanupPreview(), api.listBackups(), api.getMaintenanceCounts(), api.getSmartStatus(),
      ]);
      setPreview(p);
      setBackups(b);
      setCounts(c);
      setSmart(s);
      setSelected(new Set());
      setError(null);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  async function pickPath(directory: boolean, setter: (v: string) => void) {
    try {
      const res = await openDialog({ directory, multiple: false, title: directory ? '选择目录' : '选择文件' });
      if (typeof res === 'string' && res) setter(res);
    } catch (e) { setError(String(e)); }
  }

  const selectedPaths = preview ? preview.files.filter((f) => selected.has(f.path)) : [];
  const selectedBytes = selectedPaths.reduce((sum, f) => sum + f.size_bytes, 0);

  function toggleCategory(catId: string, checked: boolean) {
    if (!preview) return;
    setSelected((prev) => {
      const next = new Set(prev);
      for (const f of preview.files) {
        if (f.category === catId) checked ? next.add(f.path) : next.delete(f.path);
      }
      return next;
    });
  }

  async function doCleanup(token: ConfirmToken) {
    if (!pendingCleanup) return;
    const res = await api.executeCleanup(pendingCleanup, token.token);
    setCleanupResult(res);
    setMessage(`已清理 ${res.removed_files} 个文件，释放 ${formatBytes(res.freed_bytes)}；跳过 ${res.skipped.length} 项`);
    setPendingCleanup(null);
    await load();
  }

  async function createBackup() {
    try {
      const res = await api.createBackup(extraDirs);
      setMessage(`已创建备份 ${res.filename}（${res.entries} 个条目，${formatBytes(res.size_bytes)}，SHA-256 已生成）`);
      await load();
    } catch (e) { setError(String(e)); }
  }

  async function verifyBackup(path: string) {
    try { setVerifyResult(await api.verifyBackup(path)); } catch (e) { setError(String(e)); }
  }

  async function doRestore(token: ConfirmToken) {
    if (!pendingRestore) return;
    const res = await api.restoreBackup(pendingRestore, token.token);
    setMessage(res.message + (res.safety_copy ? ` 当前副本：${res.safety_copy}` : ''));
    setPendingRestore(null);
  }

  async function computeHash() {
    if (!hashPath.trim()) return;
    try { setHashResult(await api.hashFile(hashPath.trim(), hashExpected.trim() || null)); }
    catch (e) { setError(String(e)); }
  }

  async function scanFiles() {
    if (!scanRoot.trim()) return;
    try { setScanResult(await api.scanFiles(scanRoot.trim(), minLargeMb)); }
    catch (e) { setError(String(e)); }
  }

  async function purgeOld() {
    try {
      const n = await api.purgeOldData(purgeDays);
      setMessage(`已按保留 ${purgeDays} 天清理 ${n} 条历史记录`);
      await load();
    } catch (e) { setError(String(e)); }
  }

  async function doClearAll(token: ConfirmToken) {
    await api.clearAllHistory(token.token);
    setPendingClear(false);
    setMessage('本软件全部历史记录已清空，本次清空操作已写入审计日志');
    await load();
  }

  async function doSecureDelete(token: ConfirmToken) {
    if (!pendingSecure) return;
    const msg = await api.secureDeleteFile(pendingSecure, token.token);
    setMessage(msg);
    setPendingSecure(null);
    setSecurePath('');
  }

  async function exportReport(format: 'csv' | 'json' | 'html') {
    try {
      const res = await api.exportFullReport(format);
      const mime = format === 'csv' ? 'text/csv;charset=utf-8' : format === 'json' ? 'application/json;charset=utf-8' : 'text/html;charset=utf-8';
      downloadText(res.filename, res.content, mime);
      setMessage(`已本地生成并下载 ${res.filename}（${res.rows} 条记录；HTML 为自包含离线报告）`);
    } catch (e) { setError(String(e)); }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">数据维护</h1>
          <p className="muted">清理预览优先、本地备份校验、完整性工具与隐私擦除 · 所有高危操作走二次确认与审计</p>
        </div>
        <button onClick={() => void load()} className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs dark:border-slate-700">
          <RefreshCw size={13} /> 刷新
        </button>
      </div>
      {error && <div className="panel border-rose-300 p-3 text-xs text-rose-700 dark:border-rose-800 dark:text-rose-400">{error}</div>}
      {message && <div className="panel border-sky-300 p-3 text-xs text-sky-700 dark:border-sky-800 dark:text-sky-400">{message}</div>}

      <div className="flex flex-wrap gap-2">
        {([['cleanup', '垃圾与缓存清理'], ['backup', '备份与恢复'], ['integrity', '完整性与磁盘'], ['privacy', '隐私擦除与导出']] as const).map(([k, label]) => (
          <button key={k} onClick={() => setTab(k)}
            className={`rounded-md px-3 py-1.5 text-xs ${tab === k ? 'bg-sky-600 text-white' : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'}`}>
            {label}
          </button>
        ))}
      </div>

      {tab === 'cleanup' && (
        <div className="space-y-4">
          <div className="panel p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="panel-title">清理预览（只读扫描，不自动删除）</div>
              <div className="text-xs text-slate-600 dark:text-slate-300">
                已选 {selectedPaths.length} / {preview?.total_files ?? 0} 个 · {formatBytes(selectedBytes)}
              </div>
            </div>
            <p className="muted mt-1 text-xs">自动跳过 10 分钟内修改的文件、占用/无权限文件、符号链接与系统关键路径；仅清理普通文件。</p>
            <div className="mt-3 grid gap-2 sm:grid-cols-3">
              {preview?.categories.map((cat) => {
                const ids = preview.files.filter((f) => f.category === cat.id).map((f) => f.path);
                const allChecked = ids.length > 0 && ids.every((p) => selected.has(p));
                return (
                  <div key={cat.id} className="rounded-lg border border-slate-200 p-3 text-xs dark:border-slate-700">
                    <div className="flex items-center justify-between gap-2">
                      <label className="flex items-center gap-2 font-medium">
                        <input type="checkbox" checked={allChecked} disabled={ids.length === 0} onChange={(e) => toggleCategory(cat.id, e.target.checked)} />
                        {cat.label}
                      </label>
                    </div>
                    <div className="muted mt-1">{cat.file_count} 个文件 · {formatBytes(cat.total_bytes)}</div>
                    <div className="muted mt-1 break-all font-mono text-[10px]">{cat.root}</div>
                    {cat.capability.status !== 'full' && <div className="mt-1 text-[11px] text-amber-700 dark:text-amber-400">{cat.capability.reason}</div>}
                  </div>
                );
              })}
            </div>
            <div className="mt-3 flex items-center justify-end">
              <button disabled={selectedPaths.length === 0}
                onClick={() => setPendingCleanup(selectedPaths.map((f) => f.path))}
                className="inline-flex items-center gap-1 rounded-md bg-rose-600 px-3 py-1.5 text-xs text-white disabled:opacity-40">
                <Trash2 size={13} /> 清理选中文件（需二次确认）
              </button>
            </div>
            {preview && preview.skipped.length > 0 && (
              <details className="mt-3 text-xs">
                <summary className="muted cursor-pointer">扫描跳过项（{preview.skipped.length}）</summary>
                <div className="mt-1 max-h-32 overflow-y-auto rounded bg-slate-50 p-2 font-mono text-[11px] dark:bg-slate-800/60">
                  {preview.skipped.map((s, i) => <div key={i}>{s}</div>)}
                </div>
              </details>
            )}
          </div>
          <div className="panel overflow-hidden">
            <div className="border-b border-slate-200 px-4 py-2.5 panel-title dark:border-slate-800">候选文件清单（前 200 项）</div>
            <div className="max-h-80 overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-slate-50 text-slate-500 dark:bg-slate-800 dark:text-slate-400">
                  <tr><th className="px-4 py-2 font-normal">勾选</th><th className="px-3 py-2 font-normal">路径</th><th className="px-3 py-2 font-normal">分类</th><th className="px-3 py-2 font-normal">大小</th><th className="px-3 py-2 font-normal">修改时间</th></tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {preview?.files.slice(0, 200).map((f) => (
                    <tr key={f.path}>
                      <td className="px-4 py-1.5"><input type="checkbox" checked={selected.has(f.path)} onChange={(e) => setSelected((prev) => {
                        const next = new Set(prev); e.target.checked ? next.add(f.path) : next.delete(f.path); return next;
                      })} /></td>
                      <td className="max-w-md truncate px-3 py-1.5 font-mono text-[11px]" title={f.path}>{f.path}</td>
                      <td className="px-3 py-1.5 muted">{f.category}</td>
                      <td className="px-3 py-1.5 tabular-nums">{formatBytes(f.size_bytes)}</td>
                      <td className="px-3 py-1.5 muted tabular-nums">{f.modified}</td>
                    </tr>
                  ))}
                  {(!preview || preview.files.length === 0) && <tr><td colSpan={5} className="px-4 py-8 text-center text-slate-400">未发现可安全清理的临时文件</td></tr>}
                </tbody>
              </table>
            </div>
          </div>
          {cleanupResult && (
            <div className="panel p-3 text-xs">
              <div className="font-medium">本次清理结果</div>
              <div className="muted mt-1">删除 {cleanupResult.removed_files} 个 · 释放 {formatBytes(cleanupResult.freed_bytes)} · 跳过 {cleanupResult.skipped.length} 个</div>
              {cleanupResult.skipped.length > 0 && <pre className="mt-2 max-h-28 overflow-auto rounded bg-slate-50 p-2 text-[11px] dark:bg-slate-800/60">{cleanupResult.skipped.slice(0, 20).join('\n')}</pre>}
            </div>
          )}
        </div>
      )}

      {tab === 'backup' && (
        <div className="space-y-4">
          <div className="panel p-4 space-y-3">
            <div className="panel-title">创建带时间戳的 ZIP 快照备份</div>
            <p className="muted text-xs">默认包含当前 localguard.db（先执行 WAL checkpoint），并生成配套 SHA-256 校验清单；可附加本地重要目录。</p>
            <div className="flex flex-wrap gap-2">
              <button onClick={() => void pickPath(true, (v) => setExtraDirs((prev) => [...new Set([...prev, v])]))}
                className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-3 py-1.5 text-xs dark:border-slate-700">
                <FolderOpen size={13} /> 添加备份目录
              </button>
              <button onClick={() => void createBackup()} className="rounded-md bg-sky-600 px-3 py-1.5 text-xs text-white">创建备份</button>
            </div>
            {extraDirs.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {extraDirs.map((d) => <span key={d} className="inline-flex items-center gap-1 rounded border border-slate-200 px-2 py-1 text-[11px] dark:border-slate-700">
                  <span className="max-w-xs truncate font-mono">{d}</span>
                  <button onClick={() => setExtraDirs((prev) => prev.filter((x) => x !== d))} className="text-slate-400 hover:text-rose-600">×</button>
                </span>)}
              </div>
            )}
          </div>
          <div className="panel p-4 space-y-2">
            <div className="panel-title">已有备份（{backups.length}）</div>
            {verifyResult && <div className={`rounded p-2 text-xs ${verifyResult.valid ? 'bg-emerald-50 text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-300' : 'bg-rose-50 text-rose-700 dark:bg-rose-500/10 dark:text-rose-300'}`}>
              {verifyResult.valid ? '校验通过' : '校验失败'}：{verifyResult.reason} · 条目 {verifyResult.entries}
            </div>}
            {backups.map((b) => (
              <div key={b.filename} className="rounded-lg border border-slate-200 p-3 text-xs dark:border-slate-700">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium font-mono">{b.filename}</span>
                  <span className="muted">{formatDateTime(b.created_at)} · {formatBytes(b.size_bytes)} · {b.entries} 条目</span>
                </div>
                <div className="muted mt-1 break-all font-mono text-[11px]">SHA-256: {b.sha256}</div>
                <div className="mt-2 flex gap-2">
                  <button onClick={() => void verifyBackup(b.path)} className="inline-flex items-center gap-1 rounded border border-slate-200 px-2 py-1 text-[11px] dark:border-slate-700"><ShieldCheck size={12} /> 校验</button>
                  <button onClick={() => setPendingRestore(b.path)} className="rounded border border-rose-300 px-2 py-1 text-[11px] text-rose-700 dark:border-rose-800 dark:text-rose-400">恢复（需二次确认）</button>
                </div>
              </div>
            ))}
            {backups.length === 0 && <div className="muted text-xs">暂无备份</div>}
          </div>
        </div>
      )}

      {tab === 'integrity' && (
        <div className="space-y-4">
          <div className="panel p-4 space-y-3">
            <div className="panel-title">单文件 SHA-256 生成与比对</div>
            <div className="flex flex-wrap gap-2">
              <input value={hashPath} onChange={(e) => setHashPath(e.target.value)} placeholder="本地文件绝对路径"
                className="min-w-[280px] flex-1 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-900" />
              <button onClick={() => void pickPath(false, setHashPath)} className="rounded-md border border-slate-200 px-2.5 py-1.5 text-xs dark:border-slate-700">选择文件</button>
              <button onClick={() => void computeHash()} className="rounded-md bg-sky-600 px-3 py-1.5 text-xs text-white">计算</button>
            </div>
            <input value={hashExpected} onChange={(e) => setHashExpected(e.target.value)} placeholder="预期 SHA-256（可选，用于比对）"
              className="w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-900" />
            {hashResult && <div className="rounded-lg bg-slate-50 p-2.5 text-xs dark:bg-slate-800/60">
              <div className="break-all font-mono">SHA-256: {hashResult.sha256}</div>
              {hashResult.matched !== null && <div className="mt-1">{hashResult.matched ? <span className="chip-normal">与预期一致</span> : <span className="chip-danger">与预期不一致</span>}</div>}
            </div>}
          </div>

          <div className="panel p-4 space-y-3">
            <div className="panel-title">大文件 / 重复文件只读扫描（仅展示，不自动删除）</div>
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-[260px] flex-1">
                <div className="muted mb-1">扫描根目录</div>
                <input value={scanRoot} onChange={(e) => setScanRoot(e.target.value)} placeholder="例如 D:\Documents"
                  className="w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-900" />
              </div>
              <button onClick={() => void pickPath(true, setScanRoot)} className="rounded-md border border-slate-200 px-2.5 py-1.5 text-xs dark:border-slate-700">选择目录</button>
              <label className="flex items-center gap-1 text-xs muted">大于
                <input type="number" min={1} max={10000} value={minLargeMb} onChange={(e) => setMinLargeMb(Number(e.target.value))}
                  className="w-16 rounded border border-slate-200 bg-white px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-900" /> MB
              </label>
              <button onClick={() => void scanFiles()} className="rounded-md bg-sky-600 px-3 py-1.5 text-xs text-white">开始扫描</button>
            </div>
            {scanResult && <div className="space-y-2 text-xs">
              <CapabilityNotice info={scanResult.capability} title="扫描状态" />
              <div className="muted">已扫描 {scanResult.scanned_files} 个文件 · 大文件 {scanResult.large_files.length} 个 · 重复组 {scanResult.duplicate_groups.length} 组</div>
              {scanResult.duplicate_groups.length > 0 && <div className="max-h-40 overflow-y-auto rounded bg-slate-50 p-2 dark:bg-slate-800/60">
                {scanResult.duplicate_groups.slice(0, 20).map((g) => (
                  <div key={g.sha256} className="mb-1.5"><span className="font-medium">{formatBytes(g.size_bytes)}</span> · {g.files.length} 个相同文件 <span className="muted">({g.sha256.slice(0, 12)}…)</span>
                    {g.files.map((f) => <div key={f} className="muted break-all font-mono text-[11px]">{f}</div>)}
                  </div>
                ))}
              </div>}
            </div>}
          </div>

          <div className="panel p-4 space-y-2">
            <div className="panel-title">磁盘 S.M.A.R.T 健康状态（只读）</div>
            {smart && <CapabilityNotice info={smart.capability} title="探测能力" />}
            {smart?.disks.map((d) => (
              <div key={d.name} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 p-2.5 text-xs dark:border-slate-700">
                <div>
                  <div className="font-medium">{d.name}</div>
                  <div className="muted">{d.media_type ?? '介质未知'} {d.size_bytes ? `· ${formatBytes(d.size_bytes)}` : ''} · {d.details.join('；')}</div>
                </div>
                <div className="flex items-center gap-2">
                  <span className={d.health.toLowerCase() === 'healthy' ? 'chip-normal' : 'chip-warning'}>{d.health}</span>
                  {d.temperature_c !== null && <span className="chip-info">{d.temperature_c.toFixed(1)} °C</span>}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'privacy' && (
        <div className="space-y-4">
          <div className="panel p-4 space-y-3">
            <div className="panel-title">本地数据保留与隐私擦除</div>
            {counts && <div className="grid gap-2 text-xs sm:grid-cols-3 lg:grid-cols-6">
              {([['指标采样', counts.metric_samples], ['进程快照', counts.process_snapshots], ['连接记录', counts.connections],
                ['告警', counts.alerts], ['审计日志', counts.audit_log], ['维护记录', counts.maintenance_records]] as const).map(([k, v]) => (
                <div key={k} className="rounded-lg bg-slate-50 p-2.5 dark:bg-slate-800/60"><div className="muted">{k}</div><div className="mt-1 text-base font-semibold tabular-nums">{v}</div></div>
              ))}
            </div>}
            <div className="flex flex-wrap items-center gap-2">
              <label className="flex items-center gap-1 text-xs">保留天数
                <input type="number" min={1} max={3650} value={purgeDays} onChange={(e) => setPurgeDays(Number(e.target.value))}
                  className="w-20 rounded border border-slate-200 bg-white px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-900" />
              </label>
              <button onClick={() => void purgeOld()} className="rounded-md border border-slate-200 px-3 py-1.5 text-xs dark:border-slate-700">按天数清理历史</button>
              <button onClick={() => setPendingClear(true)} className="rounded-md bg-rose-600 px-3 py-1.5 text-xs text-white">一键清空本软件全部历史记录</button>
            </div>
          </div>

          <div className="panel p-4 space-y-2">
            <div className="panel-title">单文件安全覆写删除（3 遍覆写）</div>
            <p className="muted text-xs">严格禁止系统关键目录、LocalGuard 数据目录与运行文件；受 SSD 磨损均衡影响，不保证物理介质不可恢复。</p>
            <div className="flex flex-wrap gap-2">
              <input value={securePath} onChange={(e) => setSecurePath(e.target.value)} placeholder="非系统目录的普通文件绝对路径"
                className="min-w-[280px] flex-1 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-900" />
              <button onClick={() => void pickPath(false, setSecurePath)} className="rounded-md border border-slate-200 px-2.5 py-1.5 text-xs dark:border-slate-700">选择文件</button>
              <button disabled={!securePath.trim()} onClick={() => setPendingSecure(securePath.trim())}
                className="rounded-md bg-rose-600 px-3 py-1.5 text-xs text-white disabled:opacity-40">覆写删除</button>
            </div>
          </div>

          <div className="panel p-4 space-y-2">
            <div className="panel-title">离线综合报告导出（CSV / JSON / 自包含 HTML）</div>
            <p className="muted text-xs">包含系统概览、健康评分与扣分项、异常卡片、网络连接审计、告警与维护记录；HTML 报告无外链字体/脚本/样式。</p>
            <div className="flex flex-wrap gap-2">
              {(['csv', 'json', 'html'] as const).map((f) => (
                <button key={f} onClick={() => void exportReport(f)} className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-3 py-1.5 text-xs uppercase dark:border-slate-700">
                  <Download size={13} /> {f}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {pendingCleanup && (
        <ConfirmDialog title={`清理 ${pendingCleanup.length} 个临时文件`}
          requestToken={() => api.requestCleanupToken(pendingCleanup)}
          onConfirm={doCleanup}
          onCancel={() => setPendingCleanup(null)} />
      )}
      {pendingRestore && (
        <ConfirmDialog title="从备份恢复数据库"
          requestToken={() => api.requestRestoreToken(pendingRestore)}
          onConfirm={doRestore}
          onCancel={() => setPendingRestore(null)} />
      )}
      {pendingClear && (
        <ConfirmDialog title="一键清空全部历史记录"
          requestToken={() => api.requestClearHistoryToken()}
          onConfirm={doClearAll}
          onCancel={() => setPendingClear(false)} />
      )}
      {pendingSecure && (
        <ConfirmDialog title="单文件安全覆写删除"
          requestToken={() => api.requestSecureDeleteToken(pendingSecure)}
          onConfirm={doSecureDelete}
          onCancel={() => setPendingSecure(null)} />
      )}
    </div>
  );
}
