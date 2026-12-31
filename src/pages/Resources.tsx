import { useCallback, useEffect, useMemo, useState } from 'react';
import { Cpu, HardDrive, MemoryStick, Wifi } from 'lucide-react';
import { api } from '../api/tauri';
import { CapabilityBadge } from '../components/Badges';
import { LineChart, type ChartSeries } from '../components/LineChart';
import { ProcessTable } from '../components/ProcessTable';
import { formatBytes, formatDateTime, formatRate, formatTime } from '../hooks/format';
import type { HistoryResponse, MetricPoint, ProcessInfo, ResourceSnapshot } from '../types';

type Range = 'realtime' | '1h' | '24h' | '7d';
type MetricKey = 'cpu' | 'mem' | 'rx' | 'tx' | 'read' | 'write';

const METRIC_DEFS: Record<MetricKey, { label: string; color: string; fmt: (v: number) => string }> = {
  cpu: { label: 'CPU %', color: '#0ea5e9', fmt: (v) => `${v.toFixed(1)}%` },
  mem: { label: '内存 %', color: '#8b5cf6', fmt: (v) => `${v.toFixed(1)}%` },
  rx: { label: '下行', color: '#10b981', fmt: formatRate },
  tx: { label: '上行', color: '#f59e0b', fmt: formatRate },
  read: { label: '磁盘读', color: '#6366f1', fmt: formatRate },
  write: { label: '磁盘写', color: '#ec4899', fmt: formatRate },
};

interface Props {
  dark: boolean;
}

export function Resources({ dark }: Props) {
  const [resources, setResources] = useState<ResourceSnapshot | null>(null);
  const [processes, setProcesses] = useState<ProcessInfo[]>([]);
  const [procAt, setProcAt] = useState<string>('');
  const [realtime, setRealtime] = useState<MetricPoint[]>([]);
  const [range, setRange] = useState<Range>('realtime');
  const [history, setHistory] = useState<HistoryResponse | null>(null);
  const [active, setActive] = useState<Record<MetricKey, boolean>>({
    cpu: true, mem: true, rx: true, tx: true, read: false, write: false,
  });
  const [error, setError] = useState<string | null>(null);

  const loadResources = useCallback(async () => {
    try {
      const r = await api.getResources();
      setResources(r);
      setError(null);
      const memPct = r.memory.total_bytes > 0 ? (r.memory.used_bytes / r.memory.total_bytes) * 100 : 0;
      setRealtime((prev) => [
        ...prev.slice(-59),
        {
          ts: r.collected_at,
          cpu_pct: r.cpu.total_pct,
          mem_pct: memPct,
          disk_read_bps: r.disk.read_bytes_per_sec,
          disk_write_bps: r.disk.write_bytes_per_sec,
          net_rx_bps: r.network.rx_bytes_per_sec,
          net_tx_bps: r.network.tx_bytes_per_sec,
        },
      ]);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  const loadProcesses = useCallback(async () => {
    try {
      const res = await api.getProcesses();
      setProcesses(res.processes);
      setProcAt(res.collected_at);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  const loadHistory = useCallback(async (r: Range) => {
    if (r === 'realtime') return;
    try {
      setHistory(await api.getHistory(r));
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    void loadResources();
    void loadProcesses();
    const t1 = window.setInterval(() => void loadResources(), 2000);
    const t2 = window.setInterval(() => void loadProcesses(), 5000);
    return () => { window.clearInterval(t1); window.clearInterval(t2); };
  }, [loadResources, loadProcesses]);

  useEffect(() => {
    void loadHistory(range);
    if (range === 'realtime') return;
    const id = window.setInterval(() => void loadHistory(range), 20000);
    return () => window.clearInterval(id);
  }, [range, loadHistory]);

  const points = range === 'realtime' ? realtime : (history?.points ?? []);
  const labels = useMemo(
    () => points.map((p) => (range === 'realtime' ? formatTime(p.ts) : p.ts)),
    [points, range],
  );
  const series = useMemo<ChartSeries[]>(
    () =>
      (Object.keys(METRIC_DEFS) as MetricKey[])
        .filter((k) => active[k])
        .map((k) => {
          const def = METRIC_DEFS[k];
          return {
            name: def.label,
            color: def.color,
            area: k === 'cpu' || k === 'mem',
            data: points.map((p) => {
              switch (k) {
                case 'cpu': return p.cpu_pct;
                case 'mem': return p.mem_pct;
                case 'rx': return p.net_rx_bps;
                case 'tx': return p.net_tx_bps;
                case 'read': return p.disk_read_bps;
                case 'write': return p.disk_write_bps;
              }
            }),
          };
        }),
    [active, points],
  );
  const percentOnly = series.length > 0 &&
    (Object.keys(METRIC_DEFS) as MetricKey[]).every((k) => !active[k] || k === 'cpu' || k === 'mem');
  const valueFormatter = (v: number) => (percentOnly ? `${v.toFixed(1)}%` : formatRate(v));

  const memPct = resources && resources.memory.total_bytes > 0
    ? (resources.memory.used_bytes / resources.memory.total_bytes) * 100 : 0;
  const diskFree = resources && resources.disk.total_bytes > 0
    ? resources.disk.total_bytes - resources.disk.used_bytes : 0;

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">资源监控</h1>
        <p className="muted">实时采集与历史趋势 · 数据源为本机系统性能计数器，不使用模拟值</p>
      </div>
      {error && <div className="panel border-rose-300 p-3 text-xs text-rose-700 dark:border-rose-800 dark:text-rose-400">采集异常：{error}</div>}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="panel p-4">
          <div className="mb-2 flex items-center gap-1.5 muted"><Cpu size={14} /> CPU</div>
          <div className="text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            {resources ? `${resources.cpu.total_pct.toFixed(1)}%` : '—'}
          </div>
          <div className="muted mt-1">{resources?.cpu.core_pcts.length ?? 0} 核心 · {resources?.cpu.freq_mhz ?? '—'} MHz</div>
          <div className="mt-2 flex items-center gap-1.5">
            <span className="muted">温度</span>
            {resources && <CapabilityBadge info={resources.cpu.temperature_c} />}
          </div>
          {resources?.cpu.temperature_c.reason && <div className="muted mt-1">{resources.cpu.temperature_c.reason}</div>}
        </div>
        <div className="panel p-4">
          <div className="mb-2 flex items-center gap-1.5 muted"><MemoryStick size={14} /> 内存</div>
          <div className="text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">{memPct.toFixed(1)}%</div>
          <div className="muted mt-1">
            已用 {formatBytes(resources?.memory.used_bytes ?? 0)} / {formatBytes(resources?.memory.total_bytes ?? 0)}
          </div>
          <div className="muted mt-1">
            可用 {formatBytes(resources?.memory.available_bytes ?? 0)} · 交换区 {formatBytes(resources?.memory.swap_used_bytes ?? 0)} / {formatBytes(resources?.memory.swap_total_bytes ?? 0)}
          </div>
        </div>
        <div className="panel p-4">
          <div className="mb-2 flex items-center gap-1.5 muted"><HardDrive size={14} /> 磁盘</div>
          <div className="text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            {formatBytes(diskFree)}
          </div>
          <div className="muted mt-1">可用 / 共 {formatBytes(resources?.disk.total_bytes ?? 0)}</div>
          <div className="muted mt-1">
            读 {formatRate(resources?.disk.read_bytes_per_sec ?? 0)} · 写 {formatRate(resources?.disk.write_bytes_per_sec ?? 0)}
          </div>
        </div>
        <div className="panel p-4">
          <div className="mb-2 flex items-center gap-1.5 muted"><Wifi size={14} /> 网络</div>
          <div className="text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            ↓ {formatRate(resources?.network.rx_bytes_per_sec ?? 0)}
          </div>
          <div className="text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            ↑ {formatRate(resources?.network.tx_bytes_per_sec ?? 0)}
          </div>
          <div className="muted mt-1">
            累计 ↓{formatBytes(resources?.network.total_rx_bytes ?? 0)} ↑{formatBytes(resources?.network.total_tx_bytes ?? 0)}
          </div>
          <div className="mt-2 flex items-center gap-1.5">
            <span className="muted">GPU</span>
            {resources && <CapabilityBadge info={resources.gpu} />}
          </div>
        </div>
      </div>

      <div className="panel p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="panel-title">资源曲线</div>
          <div className="flex flex-wrap gap-1">
            {(['realtime', '1h', '24h', '7d'] as Range[]).map((r) => (
              <button
                key={r}
                onClick={() => setRange(r)}
                className={`rounded-md px-2.5 py-1 text-xs ${range === r
                  ? 'bg-sky-600 text-white'
                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700'}`}
              >
                {r === 'realtime' ? '实时' : `最近 ${r}`}
              </button>
            ))}
          </div>
        </div>
        <div className="mb-2 flex flex-wrap gap-2">
          {(Object.keys(METRIC_DEFS) as MetricKey[]).map((k) => (
            <button
              key={k}
              onClick={() => setActive((prev) => ({ ...prev, [k]: !prev[k] }))}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] ${
                active[k]
                  ? 'border-slate-300 bg-white text-slate-700 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200'
                  : 'border-transparent text-slate-400'
              }`}
            >
              <span className="h-2 w-2 rounded-full" style={{ backgroundColor: active[k] ? METRIC_DEFS[k].color : '#94a3b8' }} />
              {METRIC_DEFS[k].label}
            </button>
          ))}
        </div>
        <LineChart labels={labels} series={series} dark={dark} valueFormatter={valueFormatter} height={230} />
        {range !== 'realtime' && history && (
          <div className="muted mt-2">
            {history.points.length} 个聚合点（{history.bucket_secs} 秒/点）
            {history.peak_cpu_pct !== null && ` · 峰值 CPU ${history.peak_cpu_pct.toFixed(1)}%`}
            {history.peak_net_tx_bps !== null && ` · 峰值上行 ${formatRate(history.peak_net_tx_bps)}`}
          </div>
        )}
        {range === 'realtime' && <div className="muted mt-2">保留最近 60 个实时采样点；历史数据按 1 小时 / 24 小时 / 7 天降采样存储于本地 SQLite。</div>}
      </div>

      <ProcessTable processes={processes} collectedAt={procAt} />

      {resources && (
        <div className="muted flex flex-wrap gap-3">
          <span>核心占用：{resources.cpu.core_pcts.map((v, i) => `C${i} ${v.toFixed(0)}%`).join(' · ')}</span>
          <span>采集于 {formatDateTime(resources.collected_at)}</span>
        </div>
      )}
    </div>
  );
}
