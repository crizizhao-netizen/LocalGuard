import { useCallback, useEffect, useRef, useState } from 'react';
import { RefreshCw, Save, Trash2 } from 'lucide-react';
import { api } from '../api/tauri';
import type {
  BaselineDiff, BaselineEntry, CapabilityInfo, ConfirmToken, SignatureResult, SignatureTarget,
  StartupItem, StartupSnapshot,
} from '../types';
import { CapabilityNotice, RiskBadge } from '../components/Badges';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { formatDateTime } from '../hooks/format';

type Tab = 'startup' | 'baseline';

export function StartupBaseline() {
  const [tab, setTab] = useState<Tab>('startup');
  const [snapshot, setSnapshot] = useState<StartupSnapshot | null>(null);
  const [baselines, setBaselines] = useState<BaselineEntry[]>([]);
  const [label, setLabel] = useState('');
  const [diff, setDiff] = useState<BaselineDiff | null>(null);
  const [query, setQuery] = useState('');
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pendingToggle, setPendingToggle] = useState<{ id: string; enable: boolean } | null>(null);
  const [pendingDeleteBaseline, setPendingDeleteBaseline] = useState<number | null>(null);
  const [sigProgress, setSigProgress] = useState<{ done: number; total: number } | null>(null);
  const loadSeq = useRef(0);

  const applySignatureResults = useCallback((prev: StartupSnapshot, results: SignatureResult[]): StartupSnapshot => {
    const map = new Map(results.map((r) => [`${r.kind}|${r.id}`, r]));
    return {
      ...prev,
      items: prev.items.map((i) => {
        const r = map.get(`startup|${i.id}`);
        if (!r) return i;
        return {
          ...i,
          signed: r.signed,
          signer: r.signer,
          risk: r.signed === false ? 'warning' : i.risk,
          evidence: r.signed === false ? `${i.location} 中的 ${i.name} 未通过数字签名校验` : i.evidence,
        };
      }),
      services: prev.services.map((s) => {
        const r = map.get(`service|${s.name}`);
        return r ? { ...s, signed: r.signed } : s;
      }),
    };
  }, []);

  const load = useCallback(async () => {
    const seq = ++loadSeq.current;
    try {
      const [s, b] = await Promise.all([api.getStartupSnapshot(), api.listBaselines()]);
      setSnapshot(s);
      setBaselines(b);
      setError(null);
      // 清单已立即可用；签名分批异步补齐，不阻塞页面交互
      const targets: SignatureTarget[] = [
        ...s.items.filter((i) => i.path).map((i) => ({ kind: 'startup' as const, id: i.id, path: i.path! })),
        ...s.services.filter((x) => x.exe_path).map((x) => ({ kind: 'service' as const, id: x.name, path: x.exe_path! })),
      ];
      setSigProgress({ done: 0, total: targets.length });
      for (let i = 0; i < targets.length; i += 30) {
        if (seq !== loadSeq.current) return;
        const batch = targets.slice(i, i + 30);
        try {
          const results = await api.verifyStartupSignatures(batch);
          if (seq === loadSeq.current) {
            setSnapshot((prev) => prev ? applySignatureResults(prev, results) : prev);
          }
        } catch { /* 单批失败不影响清单展示 */ }
        if (seq !== loadSeq.current) return;
        setSigProgress({ done: Math.min(i + batch.length, targets.length), total: targets.length });
        await new Promise((r) => setTimeout(r, 0));
      }
      if (seq === loadSeq.current) setSigProgress(null);
    } catch (e) { setError(String(e)); }
  }, [applySignatureResults]);

  useEffect(() => { void load(); }, [load]);

  async function toggleStartup(token: ConfirmToken) {
    if (!pendingToggle) return;
    const msg = await api.toggleStartupItem(pendingToggle.id, pendingToggle.enable, token.token);
    setMessage(msg);
    setPendingToggle(null);
    await load();
  }

  async function saveSnapshot() {
    try {
      const name = label.trim() || `基线 ${new Date().toLocaleString('zh-CN', { hour12: false })}`;
      const res = await api.saveBaseline(name);
      setMessage(`已保存基线「${res.label}」（${res.item_count} 项，SHA-256 ${res.sha256.slice(0, 12)}…）`);
      setLabel('');
      await load();
    } catch (e) { setError(String(e)); }
  }

  async function compare(id: number) {
    try { setDiff(await api.compareBaseline(id)); } catch (e) { setError(String(e)); }
  }

  async function deleteBaseline(token: ConfirmToken) {
    if (pendingDeleteBaseline === null) return;
    await api.deleteBaseline(pendingDeleteBaseline, token.token);
    setMessage('基线快照已删除');
    setPendingDeleteBaseline(null);
    setDiff(null);
    await load();
  }

  const q = query.trim().toLowerCase();
  const filteredItems = snapshot?.items.filter((i) =>
    !q || i.name.toLowerCase().includes(q) || i.command.toLowerCase().includes(q) || i.location.toLowerCase().includes(q)
  ) ?? [];
  const caps: [string, CapabilityInfo][] = snapshot ? [
    ['注册表启动项', snapshot.registry_capability],
    ['启动文件夹', snapshot.startup_folder_capability],
    ['计划任务', snapshot.tasks_capability],
    ['系统服务', snapshot.services_capability],
    ['数字签名（WinTrust 离线）', snapshot.signature_capability],
  ] : [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">启动项与系统基线</h1>
          <p className="muted">真实枚举开机自启、计划任务与服务 · 基线差异高亮新增/消失/变更/无签名新增项</p>
        </div>
        <button onClick={() => void load()} className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs dark:border-slate-700">
          <RefreshCw size={13} /> 刷新
        </button>
      </div>
      {error && <div className="panel border-rose-300 p-3 text-xs text-rose-700 dark:border-rose-800 dark:text-rose-400">{error}</div>}
      {message && <div className="panel border-sky-300 p-3 text-xs text-sky-700 dark:border-sky-800 dark:text-sky-400">{message}</div>}
      <div className="flex gap-2">
        {([['startup', '启动项与持久化'], ['baseline', '系统基线对比']] as const).map(([k, label]) => (
          <button key={k} onClick={() => setTab(k)}
            className={`rounded-md px-3 py-1.5 text-xs ${tab === k ? 'bg-sky-600 text-white' : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'}`}>
            {label}
          </button>
        ))}
      </div>

      {tab === 'startup' && snapshot && (
        <div className="space-y-4">
          <div className="grid gap-2 sm:grid-cols-2">
            {caps.map(([title, cap]) => <CapabilityNotice key={title} info={cap} title={title} />)}
          </div>
          {sigProgress && (
            <div className="panel p-3 text-xs">
              <div className="flex items-center justify-between">
                <span>正在本地离线校验数字签名（{sigProgress.done} / {sigProgress.total}）· 清单已可浏览与操作</span>
                <span className="muted">{sigProgress.total ? Math.round(sigProgress.done / sigProgress.total * 100) : 0}%</span>
              </div>
              <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-700">
                <div className="h-full rounded-full bg-sky-500 transition-all"
                  style={{ width: `${sigProgress.total ? sigProgress.done / sigProgress.total * 100 : 0}%` }} />
              </div>
            </div>
          )}
          <div className="panel overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-2.5 dark:border-slate-800">
              <div className="panel-title">开机自启项（{filteredItems.length} / {snapshot.items.length}）</div>
              <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="筛选启动项 / 命令 / 位置"
                className="w-56 rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-800" />
            </div>
            <div className="max-h-[420px] overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800/70">
              {filteredItems.map((item: StartupItem) => (
                <div key={item.id} className="flex flex-wrap items-start justify-between gap-2 p-3 text-xs">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-medium">{item.name}</span>
                      <span className="chip-info">{item.source}</span>
                      <RiskBadge level={item.risk} />
                      <span className="muted">{item.signed === true ? '已签名' : item.signed === false ? '无签名' : '签名未校验'}</span>
                    </div>
                    <div className="muted mt-1 break-all font-mono text-[11px]">{item.command}</div>
                    <div className="muted mt-0.5">位置：{item.location}</div>
                    <div className="muted mt-0.5">依据：{item.evidence}</div>
                  </div>
                  <button onClick={() => setPendingToggle({ id: item.id, enable: !item.enabled })}
                    className={`rounded border px-2 py-1 text-[11px] ${item.enabled
                      ? 'border-rose-200 text-rose-700 dark:border-rose-800 dark:text-rose-400'
                      : 'border-emerald-200 text-emerald-700 dark:border-emerald-800 dark:text-emerald-400'}`}>
                    {item.enabled ? '禁用' : '启用'}
                  </button>
                </div>
              ))}
              {filteredItems.length === 0 && <div className="p-8 text-center text-slate-400">无匹配启动项</div>}
            </div>
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="panel p-4">
              <div className="panel-title mb-2">计划任务（{snapshot.scheduled_tasks.length}）</div>
              <div className="max-h-64 space-y-1 overflow-y-auto text-[11px]">
                {snapshot.scheduled_tasks.slice(0, 100).map((t) => (
                  <div key={`${t.task_path}\\${t.name}`} className="flex items-center justify-between gap-2 rounded bg-slate-50 px-2 py-1.5 dark:bg-slate-800/60">
                    <span className="truncate">{t.task_path}\\{t.name}</span><span className="muted">{t.state}</span>
                  </div>
                ))}
                {snapshot.scheduled_tasks.length === 0 && <div className="muted">无可读计划任务</div>}
              </div>
            </div>
            <div className="panel p-4">
              <div className="panel-title mb-2">关键系统服务（{snapshot.services.length}）</div>
              <div className="max-h-64 space-y-1 overflow-y-auto text-[11px]">
                {snapshot.services.slice(0, 100).map((s) => (
                  <div key={s.name} className="flex items-center justify-between gap-2 rounded bg-slate-50 px-2 py-1.5 dark:bg-slate-800/60">
                    <span className="truncate">{s.display_name || s.name}</span>
                    <span className="muted">{s.status} · {s.start_type} · {s.signed === true ? '已签名' : s.signed === false ? '无签名' : '待校验'}</span>
                  </div>
                ))}
                {snapshot.services.length === 0 && <div className="muted">无可读服务列表</div>}
              </div>
            </div>
          </div>
        </div>
      )}

      {tab === 'baseline' && (
        <div className="space-y-4">
          <div className="panel p-4 space-y-3">
            <div className="panel-title">保存当前系统正常状态快照</div>
            <p className="muted text-xs">包含实时进程、监听端口、启动项、系统服务与计划任务，内容 SHA-256 校验后写入本地 SQLite。</p>
            <div className="flex flex-wrap gap-2">
              <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="基线名称，例如 装机完成-正常状态"
                className="min-w-[260px] flex-1 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900" />
              <button onClick={() => void saveSnapshot()} className="inline-flex items-center gap-1 rounded-md bg-sky-600 px-3 py-1.5 text-xs text-white">
                <Save size={13} /> 保存基线
              </button>
            </div>
          </div>
          <div className="panel p-4 space-y-2">
            <div className="panel-title">历史基线（{baselines.length}）</div>
            {baselines.map((b) => (
              <div key={b.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 p-2.5 text-xs dark:border-slate-700">
                <div>
                  <div className="font-medium">{b.label}</div>
                  <div className="muted">{formatDateTime(b.created_at)} · {b.item_count} 项 · SHA-256 {b.sha256.slice(0, 12)}…</div>
                </div>
                <div className="flex gap-2">
                  <button onClick={() => void compare(b.id)} className="rounded border border-sky-300 px-2.5 py-1 text-[11px] text-sky-700 dark:border-sky-800 dark:text-sky-300">与当前对比</button>
                  <button onClick={() => setPendingDeleteBaseline(b.id)} className="rounded border border-slate-200 p-1 text-slate-400 hover:text-rose-600 dark:border-slate-700"><Trash2 size={12} /></button>
                </div>
              </div>
            ))}
            {baselines.length === 0 && <div className="muted text-xs">尚未保存基线；建议在系统正常时先保存一份快照</div>}
          </div>
          {diff && (
            <div className="space-y-3">
              <div className="panel p-3 text-xs">
                <strong>与基线「{diff.baseline_label}」对比结果：</strong>
                <span className="ml-2 chip-warning">新增 {diff.added.length}</span>
                <span className="ml-1 chip-info">消失 {diff.removed.length}</span>
                <span className="ml-1 chip-info">变更 {diff.changed.length}</span>
                <span className="ml-1 chip-danger">无签名可疑新增 {diff.unsigned_added.length}</span>
              </div>
              {([['无签名可疑新增', diff.unsigned_added, 'danger'], ['新增项', diff.added, 'warning'], ['消失项', diff.removed, 'info'], ['变更项', diff.changed, 'info']] as const).map(([title, items]) => (
                <div key={title} className="panel overflow-hidden">
                  <div className="border-b border-slate-200 px-4 py-2 panel-title dark:border-slate-800">{title}（{items.length}）</div>
                  <div className="max-h-60 overflow-y-auto divide-y divide-slate-100 text-[11px] dark:divide-slate-800/70">
                    {items.slice(0, 100).map((it, i) => (
                      <div key={i} className="p-2.5">
                        <div><span className="chip-info mr-1.5">{it.category}</span><span className="font-mono">{it.key}</span></div>
                        {it.before && <div className="muted mt-0.5">原：{it.before}</div>}
                        {it.after && <div className="text-slate-700 dark:text-slate-200">现：{it.after}</div>}
                        <div className="muted mt-0.5">依据：{it.evidence}</div>
                      </div>
                    ))}
                    {items.length === 0 && <div className="p-4 text-center text-slate-400">无</div>}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {pendingToggle && (
        <ConfirmDialog
          title={`${pendingToggle.enable ? '启用' : '禁用'}启动项`}
          requestToken={() => api.requestStartupToggleToken(pendingToggle.id, pendingToggle.enable)}
          onConfirm={toggleStartup}
          onCancel={() => setPendingToggle(null)} />
      )}
      {pendingDeleteBaseline !== null && (
        <ConfirmDialog
          title="删除历史基线快照"
          requestToken={() => api.requestDeleteBaselineToken(pendingDeleteBaseline)}
          onConfirm={deleteBaseline}
          onCancel={() => setPendingDeleteBaseline(null)} />
      )}
    </div>
  );
}
