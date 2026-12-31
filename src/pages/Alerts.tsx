import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Save } from 'lucide-react';
import { api } from '../api/tauri';
import type { AlertItem, AlertRule, AuditLogItem, RiskLevel } from '../types';
import { ConfidenceBadge, RiskBadge } from '../components/Badges';
import { formatDateTime } from '../hooks/format';

type Tab = 'alerts' | 'rules' | 'audit';

const ruleUnit: Record<string, string> = {
  cpu_high: '%', mem_high: '%', disk_low: '%',
  unsigned_public_outbound: '个', high_churn: '条/次', rdp_or_remote_tool: '个',
};

export function Alerts() {
  const [tab, setTab] = useState<Tab>('alerts');
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [rules, setRules] = useState<AlertRule[]>([]);
  const [audit, setAudit] = useState<AuditLogItem[]>([]);
  const [filter, setFilter] = useState<'all' | RiskLevel>('all');
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [a, r, u] = await Promise.all([
        api.listAlertsFiltered(200, filter === 'all' ? undefined : filter, unreadOnly),
        api.listAlertRules(),
        api.listAuditLogs(200),
      ]);
      setAlerts(a.alerts);
      setRules(r);
      setAudit(u.items);
      setError(null);
    } catch (e) { setError(String(e)); }
  }, [filter, unreadOnly]);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 10000);
    return () => window.clearInterval(id);
  }, [load]);

  async function mark(ids: number[], acknowledged: boolean) {
    try {
      const n = await api.setAlertsAcknowledged(ids, acknowledged);
      setMessage(`已${acknowledged ? '标记已读' : '取消已读'} ${n} 条告警`);
      await load();
    } catch (e) { setError(String(e)); }
  }

  function updateRule(id: string, patch: Partial<AlertRule>) {
    setRules((prev) => prev.map((r) => r.id === id ? { ...r, ...patch } : r));
  }

  async function saveRule(r: AlertRule) {
    try {
      await api.saveAlertRule({
        id: r.id, enabled: r.enabled, threshold: r.threshold,
        duration_secs: r.duration_secs, cooldown_secs: r.cooldown_secs, level: r.level,
      });
      setMessage(`规则「${r.name}」已保存到本地数据库`);
      await load();
    } catch (e) { setError(String(e)); }
  }

  const unreadIds = alerts.filter((a) => !a.acknowledged).map((a) => a.id);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">告警与日志</h1>
          <p className="muted">告警时间线、本地规则编辑与高危操作审计 · 规则与冷却窗口持久化到 SQLite</p>
        </div>
        <button onClick={() => void load()} className="rounded-md border border-slate-200 p-1.5 dark:border-slate-700"><RefreshCw size={14} /></button>
      </div>
      {error && <div className="panel border-rose-300 p-3 text-xs text-rose-700 dark:border-rose-800 dark:text-rose-400">{error}</div>}
      {message && <div className="panel border-sky-300 p-3 text-xs text-sky-700 dark:border-sky-800 dark:text-sky-400">{message}</div>}
      <div className="flex flex-wrap gap-2">
        {([['alerts', `告警时间线 (${alerts.length})`], ['rules', `告警规则 (${rules.length})`], ['audit', `操作审计 (${audit.length})`]] as const).map(([k, label]) => (
          <button key={k} onClick={() => setTab(k)}
            className={`rounded-md px-3 py-1.5 text-xs ${tab === k ? 'bg-sky-600 text-white' : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'}`}>
            {label}
          </button>
        ))}
      </div>

      {tab === 'alerts' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap gap-1.5">
              {([['all', '全部'], ['danger', '高风险'], ['warning', '提醒'], ['normal', '正常']] as const).map(([k, label]) => (
                <button key={k} onClick={() => setFilter(k)}
                  className={`rounded-md px-2.5 py-1 ${filter === k ? 'bg-sky-600 text-white' : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'}`}>{label}</button>
              ))}
              <label className="ml-2 flex items-center gap-1.5"><input type="checkbox" checked={unreadOnly} onChange={(e) => setUnreadOnly(e.target.checked)} />仅未读</label>
            </div>
            <div className="flex gap-2">
              <button disabled={unreadIds.length === 0} onClick={() => void mark(unreadIds, true)}
                className="rounded-md border border-slate-200 px-2.5 py-1 disabled:opacity-40 dark:border-slate-700">全部已读</button>
              <button disabled={unreadIds.length === 0} onClick={() => void mark(unreadIds, false)}
                className="rounded-md border border-slate-200 px-2.5 py-1 disabled:opacity-40 dark:border-slate-700">全部重置未读</button>
            </div>
          </div>
          <div className="panel overflow-hidden">
            {alerts.length === 0 ? <div className="p-8 text-center text-sm text-slate-400">暂无匹配告警</div> : (
              <div className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {alerts.map((a) => (
                  <div key={a.id} className={`p-3.5 text-xs ${a.acknowledged ? 'opacity-60' : ''}`}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <RiskBadge level={a.level} /><ConfidenceBadge confidence={a.confidence} />
                        <span className="font-medium text-slate-800 dark:text-slate-100">{a.title}</span>
                        <span className="chip-info">{a.source}</span>
                        {!a.acknowledged && <span className="chip-warning">未读</span>}
                      </div>
                      <div className="flex items-center gap-2">
                        <button onClick={() => void mark([a.id], !a.acknowledged)}
                          className="text-[11px] text-sky-600 hover:underline dark:text-sky-400">{a.acknowledged ? '标为未读' : '标为已读'}</button>
                        <span className="muted tabular-nums">{formatDateTime(a.ts)}</span>
                      </div>
                    </div>
                    <div className="mt-1.5 text-slate-600 dark:text-slate-300">检测依据：{a.evidence}</div>
                    <div className="text-slate-600 dark:text-slate-300">建议操作：{a.advice}</div>
                    <div className="muted mt-1">规则 {a.rule_id}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'rules' && (
        <div className="space-y-2">
          <p className="muted text-xs">修改后立即持久化；同一规则在冷却窗口内只写入一次告警，停用的规则不再产生告警。</p>
          {rules.map((r) => (
            <div key={r.id} className="panel p-3.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <label className="flex items-center gap-1.5 font-medium"><input type="checkbox" checked={r.enabled} onChange={(e) => updateRule(r.id, { enabled: e.target.checked })} />{r.name}</label>
                  <span className="muted font-mono">{r.id}</span>
                </div>
                <button onClick={() => void saveRule(r)} className="inline-flex items-center gap-1 rounded-md bg-sky-600 px-2.5 py-1 text-[11px] text-white"><Save size={12} /> 保存</button>
              </div>
              <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                <label className="flex items-center gap-1.5">阈值 ({ruleUnit[r.id] ?? ''})
                  <input type="number" step="any" min={0} value={r.threshold} onChange={(e) => updateRule(r.id, { threshold: Number(e.target.value) })}
                    className="w-24 rounded border border-slate-200 bg-white px-2 py-1 dark:border-slate-700 dark:bg-slate-900" />
                </label>
                <label className="flex items-center gap-1.5">持续(秒)
                  <input type="number" min={0} max={3600} value={r.duration_secs} onChange={(e) => updateRule(r.id, { duration_secs: Number(e.target.value) })}
                    className="w-20 rounded border border-slate-200 bg-white px-2 py-1 dark:border-slate-700 dark:bg-slate-900" />
                </label>
                <label className="flex items-center gap-1.5">冷却(秒)
                  <input type="number" min={30} max={86400} value={r.cooldown_secs} onChange={(e) => updateRule(r.id, { cooldown_secs: Number(e.target.value) })}
                    className="w-24 rounded border border-slate-200 bg-white px-2 py-1 dark:border-slate-700 dark:bg-slate-900" />
                </label>
                <label className="flex items-center gap-1.5">等级
                  <select value={r.level} onChange={(e) => updateRule(r.id, { level: e.target.value as RiskLevel })}
                    className="rounded border border-slate-200 bg-white px-2 py-1 dark:border-slate-700 dark:bg-slate-900">
                    <option value="normal">正常</option><option value="warning">提醒</option><option value="danger">高风险</option>
                  </select>
                </label>
              </div>
              <div className="muted mt-1.5">最近更新：{formatDateTime(r.updated_at)}</div>
            </div>
          ))}
        </div>
      )}

      {tab === 'audit' && (
        <div className="panel overflow-hidden">
          <div className="border-b border-slate-200 px-4 py-2.5 panel-title dark:border-slate-800">高危操作审计（只读）</div>
          <div className="max-h-[560px] overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-slate-50 text-slate-500 dark:bg-slate-800 dark:text-slate-400">
                <tr><th className="px-3 py-2 font-normal">时间</th><th className="px-3 py-2 font-normal">操作</th><th className="px-3 py-2 font-normal">目标</th><th className="px-3 py-2 font-normal">结果</th><th className="px-3 py-2 font-normal">详情 / 回滚</th></tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {audit.map((a) => (
                  <tr key={a.id}>
                    <td className="whitespace-nowrap px-3 py-2 muted tabular-nums">{formatDateTime(a.ts)}</td>
                    <td className="px-3 py-2 font-mono">{a.action}</td>
                    <td className="max-w-xs break-all px-3 py-2 font-mono text-[11px]">{a.target}</td>
                    <td className="px-3 py-2">
                      <span className={a.result === 'success' ? 'chip-normal' : a.result === 'partial' ? 'chip-warning' : 'chip-danger'}>{a.result}</span>
                    </td>
                    <td className="max-w-md break-all px-3 py-2 text-[11px] text-slate-600 dark:text-slate-300">{a.detail ?? '—'}</td>
                  </tr>
                ))}
                {audit.length === 0 && <tr><td colSpan={5} className="px-4 py-8 text-center text-slate-400">暂无操作审计记录</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
