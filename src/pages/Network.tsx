import { useCallback, useEffect, useMemo, useState } from 'react';
import { Download, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';
import { api } from '../api/tauri';
import type { ConnectionItem, GeoIpStatus, NetworkSnapshot, WhitelistItem } from '../types';
import { CapabilityNotice, ConfidenceBadge, RiskBadge } from '../components/Badges';
import { EmergencyPanel } from '../components/EmergencyPanel';
import { formatDateTime } from '../hooks/format';

const kindLabel: Record<string, string> = {
  loopback: '回环', private: '局域网', linklocal: '链路本地',
  carriergradenat: '运营商私网', public: '公网', unspecified: '未指定', multicast: '组播',
};

function GeoNotice({ geo }: { geo: GeoIpStatus }) {
  return (
    <div className={`rounded-lg border px-3 py-2 text-xs ${
      geo.status === 'full'
        ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900 dark:bg-emerald-500/10 dark:text-emerald-300'
        : 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-900 dark:bg-amber-500/10 dark:text-amber-300'
    }`}>
      <strong>离线 IP 归属：</strong>{geo.reason ?? '已加载'}（{geo.database_type}）
    </div>
  );
}

function downloadText(filename: string, content: string, format: string) {
  const mime = format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json;charset=utf-8';
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function Network() {
  const [emergency, setEmergency] = useState<{ pid: number; name: string; path: string | null } | null>(null);
  const [snapshot, setSnapshot] = useState<NetworkSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<'all' | 'public' | 'private' | 'listen'>('all');
  const [query, setQuery] = useState('');
  const [exportRange, setExportRange] = useState('current');
  const [exportFormat, setExportFormat] = useState<'csv' | 'json'>('csv');
  const [exportMsg, setExportMsg] = useState<string | null>(null);
  const [wlKind, setWlKind] = useState('process');
  const [wlValue, setWlValue] = useState('');
  const [wlNote, setWlNote] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setSnapshot(await api.getNetworkSnapshot());
      setError(null);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 5000);
    return () => window.clearInterval(id);
  }, [load]);

  const connections = useMemo(() => {
    if (!snapshot) return [] as ConnectionItem[];
    const q = query.trim().toLowerCase();
    return snapshot.connections.filter((c) => {
      if (filter === 'public' && !(c.addr_kind === 'public' && c.remote_port > 0 && c.state !== 'LISTEN')) return false;
      if (filter === 'private' && !['private', 'linklocal', 'loopback', 'carriergradenat'].includes(c.addr_kind)) return false;
      if (filter === 'listen' && c.state !== 'LISTEN') return false;
      if (!q) return true;
      return c.process_name.toLowerCase().includes(q) || String(c.pid).includes(q) ||
        c.remote_addr.includes(q) || c.local_addr.includes(q) || String(c.remote_port) === q;
    });
  }, [snapshot, filter, query]);

  async function doExport() {
    setBusy(true);
    try {
      const res = await api.exportConnections(exportRange, exportFormat);
      downloadText(res.filename, res.content, res.format);
      setExportMsg(`已导出 ${res.rows} 条本地连接记录：${res.filename}`);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function addWhitelist() {
    if (!wlValue.trim()) return;
    setBusy(true);
    try {
      const list = await api.addWhitelist(wlKind, wlValue.trim(), wlNote.trim() || null);
      setSnapshot((prev) => prev ? { ...prev, whitelist: list } : prev);
      setWlValue('');
      setWlNote('');
      await load();
    } catch (e) { setError(String(e)); } finally { setBusy(false); }
  }

  async function removeWhitelist(id: number) {
    try {
      const list = await api.removeWhitelist(id);
      setSnapshot((prev) => prev ? { ...prev, whitelist: list } : prev);
      await load();
    } catch (e) { setError(String(e)); }
  }

  if (error) {
    return <div className="space-y-3"><h1 className="text-xl font-semibold">数据去向</h1>
      <div className="panel border-rose-300 p-3 text-xs text-rose-700 dark:border-rose-800 dark:text-rose-400">读取失败：{error}</div></div>;
  }
  if (!snapshot) {
    return <div className="p-6 text-sm text-slate-500">正在枚举本机网络连接…</div>;
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">数据去向</h1>
          <p className="muted">Windows 扩展连接表 · 进程关联 · 100% 离线归属识别 · {formatDateTime(snapshot.collected_at)}</p>
        </div>
        <div className="flex items-center gap-2">
          <select value={exportRange} onChange={(e) => setExportRange(e.target.value)}
            className="rounded-md border border-slate-200 bg-white px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-900">
            <option value="current">当前连接</option><option value="1h">最近 1 小时</option>
            <option value="24h">最近 24 小时</option><option value="7d">最近 7 天</option>
          </select>
          <select value={exportFormat} onChange={(e) => setExportFormat(e.target.value as 'csv' | 'json')}
            className="rounded-md border border-slate-200 bg-white px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-900">
            <option value="csv">CSV</option><option value="json">JSON</option>
          </select>
          <button disabled={busy} onClick={() => void doExport()}
            className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 text-xs hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800">
            <Download size={13} /> 导出审计
          </button>
          <button onClick={() => void load()} className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"><RefreshCw size={14} /></button>
        </div>
      </div>
      {exportMsg && <div className="panel border-sky-300 p-2 text-xs text-sky-700 dark:border-sky-800 dark:text-sky-400">{exportMsg}</div>}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="panel p-3.5"><div className="muted">连接总数</div><div className="mt-1 text-2xl font-semibold tabular-nums">{snapshot.total_connections}</div></div>
        <div className="panel p-3.5"><div className="muted">公网外联</div><div className="mt-1 text-2xl font-semibold tabular-nums">{snapshot.public_connections}</div></div>
        <div className="panel p-3.5"><div className="muted">监听端口</div><div className="mt-1 text-2xl font-semibold tabular-nums">{snapshot.listening_count}</div></div>
        <div className="panel p-3.5"><div className="muted">非常用端口连接</div><div className="mt-1 text-2xl font-semibold tabular-nums">{snapshot.unusual_port_count}</div></div>
      </div>

      <div className="grid gap-2 lg:grid-cols-2">
        <GeoNotice geo={snapshot.geoip} />
        <CapabilityNotice title="逐连接字节统计" info={snapshot.bytes_capability} />
        <CapabilityNotice title="连接持续时间" info={snapshot.duration_capability} />
        <CapabilityNotice title="连接表枚举" info={snapshot.enum_capability} />
      </div>

      <div className="panel overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/80 px-4 py-3 dark:border-slate-800">
          <div className="flex gap-1">
            {([['all', '全部'], ['public', '公网外联'], ['private', '内网/回环'], ['listen', '监听']] as const).map(([k, label]) => (
              <button key={k} onClick={() => setFilter(k)}
                className={`rounded-md px-2.5 py-1 text-xs ${filter === k ? 'bg-sky-600 text-white' : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'}`}>
                {label}
              </button>
            ))}
          </div>
          <label className="flex items-center gap-1.5 rounded-md border border-slate-200 bg-slate-50 px-2 py-1 dark:border-slate-700 dark:bg-slate-800">
            <Search size={13} className="text-slate-400" />
            <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="进程 / IP / 端口"
              className="w-44 bg-transparent text-xs outline-none placeholder:text-slate-400" />
          </label>
        </div>
        <div className="max-h-[420px] overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-slate-50 text-slate-500 dark:bg-slate-900 dark:text-slate-400">
              <tr>
                <th className="px-3 py-2 font-normal">进程</th>
                <th className="px-3 py-2 font-normal">本地</th>
                <th className="px-3 py-2 font-normal">远程</th>
                <th className="px-3 py-2 font-normal">归属</th>
                <th className="px-3 py-2 font-normal">协议/状态</th>
                <th className="px-3 py-2 font-normal">观测时长</th>
                <th className="px-3 py-2 font-normal">风险/置信度</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {connections.map((c, i) => (
                <tr key={`${c.pid}-${c.protocol}-${c.local_addr}-${c.local_port}-${c.remote_addr}-${c.remote_port}-${i}`}
                  className={c.risk !== 'normal' ? 'bg-amber-50/40 dark:bg-amber-500/5' : ''}>
                  <td className="px-3 py-2">
                    <div className="font-medium text-slate-800 dark:text-slate-100">{c.process_name} <span className="muted">{c.pid}</span></div>
                    <div className="muted max-w-[220px] truncate" title={c.process_path ?? undefined}>{c.process_path ?? '路径受限'}</div>
                    {c.risk !== 'normal' && (
                      <div className="mt-1 max-w-[300px] text-[11px] text-amber-800 dark:text-amber-300">
                        依据：{c.evidence}<br />建议：{c.advice}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 font-mono text-[11px]">{c.local_addr}:{c.local_port}</td>
                  <td className="px-3 py-2 font-mono text-[11px]">{c.remote_addr}{c.remote_port ? `:${c.remote_port}` : ''}</td>
                  <td className="px-3 py-2">
                    <span className={c.addr_kind === 'public' ? 'chip-warning' : 'chip-normal'}>{kindLabel[c.addr_kind]}</span>
                    {c.geo_country && <div className="muted mt-0.5">离线归属：{c.geo_country}</div>}
                  </td>
                  <td className="px-3 py-2">{c.protocol}<div className="muted">{c.state}</div></td>
                  <td className="px-3 py-2 tabular-nums">{c.observed_duration_secs === null ? '—' : `${c.observed_duration_secs}s`}</td>
                  <td className="px-3 py-2">
                    <div className="flex flex-wrap gap-1"><RiskBadge level={c.risk} /><ConfidenceBadge confidence={c.confidence} /></div>
                    {c.whitelisted && <div className="muted mt-0.5">已加白名单</div>}
                    {c.pid > 0 && (
                      <button onClick={() => setEmergency({ pid: c.pid, name: c.process_name, path: c.process_path })}
                        className="mt-1 text-[11px] text-rose-600 hover:underline dark:text-rose-400">应急处置</button>
                    )}
                  </td>
                </tr>
              ))}
              {connections.length === 0 && <tr><td colSpan={7} className="px-3 py-8 text-center text-slate-400">无匹配连接</td></tr>}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel overflow-hidden">
        <div className="border-b border-slate-200/80 px-4 py-3 panel-title dark:border-slate-800">按进程聚合外联（{snapshot.processes.length}）</div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200/80 text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <tr>
                <th className="px-3 py-2 font-normal">进程</th><th className="px-3 py-2 font-normal">连接数</th>
                <th className="px-3 py-2 font-normal">公网 IP</th><th className="px-3 py-2 font-normal">非常用端口</th>
                <th className="px-3 py-2 font-normal">高频新建</th><th className="px-3 py-2 font-normal">风险/置信度</th>
                <th className="px-3 py-2 font-normal">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {snapshot.processes.map((p) => (
                <tr key={p.pid}>
                  <td className="px-3 py-2">
                    <div className="font-medium">{p.name} <span className="muted">PID {p.pid}</span></div>
                    <div className="muted max-w-[240px] truncate" title={p.path ?? undefined}>{p.path ?? '路径受限'}</div>
                    <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">依据：{p.evidence} · 建议：{p.advice}</div>
                  </td>
                  <td className="px-3 py-2 tabular-nums">{p.connection_count}</td>
                  <td className="px-3 py-2 tabular-nums">{p.public_ip_count}</td>
                  <td className="px-3 py-2 tabular-nums">{p.unusual_port_count}</td>
                  <td className="px-3 py-2">{p.high_churn ? <span className="chip-warning">近 60s 高频</span> : '—'}</td>
                  <td className="px-3 py-2"><div className="flex flex-wrap gap-1"><RiskBadge level={p.risk} /><ConfidenceBadge confidence={p.confidence} /></div></td>
                  <td className="px-3 py-2">
                    <button disabled={busy} onClick={() => { setWlKind('process'); setWlValue(p.name); }}
                      className="text-sky-600 hover:underline dark:text-sky-400">加白名单</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel p-4">
        <div className="panel-title mb-3">本地白名单（{snapshot.whitelist.length}）</div>
        <div className="mb-3 flex flex-wrap gap-2">
          <select value={wlKind} onChange={(e) => setWlKind(e.target.value)}
            className="rounded-md border border-slate-200 bg-white px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-900">
            <option value="process">进程名</option><option value="ip">IP/CIDR</option>
            <option value="port">端口</option><option value="path">路径关键字</option>
          </select>
          <input value={wlValue} onChange={(e) => setWlValue(e.target.value)} placeholder="白名单值，例如 msedge.exe"
            className="w-56 rounded-md border border-slate-200 bg-white px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-900" />
          <input value={wlNote} onChange={(e) => setWlNote(e.target.value)} placeholder="备注（可选）"
            className="w-40 rounded-md border border-slate-200 bg-white px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-900" />
          <button disabled={busy || !wlValue.trim()} onClick={() => void addWhitelist()}
            className="inline-flex items-center gap-1 rounded-md bg-sky-600 px-3 py-1 text-xs text-white disabled:opacity-50">
            <Plus size={13} /> 添加
          </button>
        </div>
        <div className="flex flex-wrap gap-2">
          {snapshot.whitelist.length === 0 && <span className="muted">暂无白名单项</span>}
          {snapshot.whitelist.map((w: WhitelistItem) => (
            <span key={w.id} className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-2 py-1 text-xs dark:border-slate-700">
              <span className="muted">{w.kind}</span> {w.value}
              <button title="移除" onClick={() => void removeWhitelist(w.id)} className="text-slate-400 hover:text-rose-600"><Trash2 size={12} /></button>
            </span>
          ))}
        </div>
      </div>
      {emergency && (
        <EmergencyPanel
          pid={emergency.pid}
          name={emergency.name}
          path={emergency.path}
          onClose={() => setEmergency(null)}
        />
      )}
    </div>
  );
}
