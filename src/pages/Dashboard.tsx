import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Cpu, HardDrive, MemoryStick, RefreshCw, Shield, Wifi } from 'lucide-react';
import { api } from '../api/tauri';
import type { DashboardData } from '../types';
import { CapabilityBadge, RiskBadge } from '../components/Badges';
import { ProcessTable } from '../components/ProcessTable';
import { formatBytes, formatDateTime, formatRate, formatUptime } from '../hooks/format';

function scoreColor(score: number) {
  if (score >= 80) return 'text-emerald-600 dark:text-emerald-400';
  if (score >= 60) return 'text-amber-600 dark:text-amber-400';
  return 'text-rose-600 dark:text-rose-400';
}

function MetricTile({ icon: Icon, label, value, sub }: {
  icon: typeof Cpu;
  label: string;
  value: string;
  sub: string;
}) {
  return (
    <div className="panel p-3.5">
      <div className="mb-2 flex items-center gap-1.5 muted">
        <Icon size={14} />
        <span>{label}</span>
      </div>
      <div className="text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">{value}</div>
      <div className="muted mt-0.5 truncate">{sub}</div>
    </div>
  );
}

export function Dashboard() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const result = await api.getDashboard();
      setData(result);
      setError(null);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 3000);
    return () => window.clearInterval(id);
  }, [load]);

  if (error) {
    return (
      <div className="space-y-4">
        <h1 className="text-xl font-semibold">系统总览</h1>
        <div className="panel border-rose-300 p-4 text-sm text-rose-700 dark:border-rose-800 dark:text-rose-400">
          读取真实系统数据失败：{error}
          <button onClick={() => void load()} className="ml-3 underline">重试</button>
        </div>
      </div>
    );
  }

  if (!data) {
    return <div className="p-6 text-sm text-slate-500">正在读取本机系统状态…</div>;
  }

  const { system, resources, health, top_processes, sample_status } = data;
  const memPct = resources.memory.total_bytes > 0
    ? (resources.memory.used_bytes / resources.memory.total_bytes) * 100
    : 0;
  const diskFreePct = resources.disk.total_bytes > 0
    ? ((resources.disk.total_bytes - resources.disk.used_bytes) / resources.disk.total_bytes) * 100
    : 100;

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">系统总览</h1>
          <p className="muted">所有数据来自本机系统 API · 最近更新 {formatDateTime(resources.collected_at)}</p>
        </div>
        <button
          onClick={() => void load()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs text-slate-600 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
        >
          <RefreshCw size={13} className={loading ? 'animate-spin' : ''} /> 刷新
        </button>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="panel p-4 lg:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <div className="panel-title">系统基础信息</div>
            <span className={system.is_admin ? 'chip-warning' : 'chip-normal'}>
              {system.is_admin ? '管理员权限' : '普通权限'}
            </span>
          </div>
          <dl className="grid grid-cols-2 gap-x-6 gap-y-2.5 text-xs sm:grid-cols-3">
            <div><dt className="muted">操作系统</dt><dd className="mt-0.5 text-slate-800 dark:text-slate-100">{system.os_name}</dd></div>
            <div><dt className="muted">版本 / 构建</dt><dd className="mt-0.5 text-slate-800 dark:text-slate-100">{system.os_version} · {system.os_build}</dd></div>
            <div><dt className="muted">架构</dt><dd className="mt-0.5 text-slate-800 dark:text-slate-100">{system.arch}</dd></div>
            <div><dt className="muted">主机名 / 用户</dt><dd className="mt-0.5 text-slate-800 dark:text-slate-100">{system.hostname} · {system.username}</dd></div>
            <div><dt className="muted">开机时长</dt><dd className="mt-0.5 text-slate-800 dark:text-slate-100">{formatUptime(system.uptime_secs)}</dd></div>
            <div><dt className="muted">启动时间</dt><dd className="mt-0.5 text-slate-800 dark:text-slate-100">{formatDateTime(system.boot_time)}</dd></div>
            <div className="col-span-1 sm:col-span-3 flex flex-wrap gap-3 border-t border-slate-100 pt-2.5 dark:border-slate-800">
              <div className="flex items-center gap-1.5">
                <span className="muted">防火墙：</span>
                <CapabilityBadge info={system.firewall_enabled} />
                {system.firewall_enabled.reason && <span className="muted">{system.firewall_enabled.reason}</span>}
              </div>
              <div className="flex items-center gap-1.5">
                <span className="muted">安全中心：</span>
                <CapabilityBadge info={system.defender_enabled} />
                {system.defender_enabled.reason && <span className="muted">{system.defender_enabled.reason}</span>}
              </div>
            </div>
          </dl>
        </div>

        <div className="panel p-4">
          <div className="mb-3 flex items-center gap-1.5 panel-title"><Shield size={14} /> 健康与隐私安全评分</div>
          <div className="flex items-end gap-4">
            <div className={`text-5xl font-semibold tabular-nums ${scoreColor(health.total)}`}>{health.total.toFixed(0)}</div>
            <div className="pb-1 text-xs text-slate-500 dark:text-slate-400">
              <div>性能分 <span className="font-medium text-slate-700 dark:text-slate-200">{health.performance.toFixed(0)}</span></div>
              <div>隐私分 <span className="font-medium text-slate-700 dark:text-slate-200">{health.privacy.toFixed(0)}</span></div>
            </div>
          </div>
          <div className="mt-3 border-t border-slate-100 pt-3 dark:border-slate-800">
            <div className="muted mb-1.5">扣分项（{health.deductions.length}）</div>
            <div className="max-h-40 space-y-2 overflow-y-auto pr-1">
              {health.deductions.length === 0 ? (
                <p className="text-xs text-emerald-700 dark:text-emerald-400">当前检测项未触发扣分。</p>
              ) : (
                health.deductions.map((d) => (
                  <div key={d.id} className="rounded-md bg-slate-50 p-2 text-[11px] dark:bg-slate-800/60">
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                        <RiskBadge level={d.level} /> {d.label}
                      </span>
                      <span className="tabular-nums text-slate-500">-{d.deduction.toFixed(0)}</span>
                    </div>
                    <div className="mt-1 text-slate-500 dark:text-slate-400">依据：{d.evidence}</div>
                    <div className="mt-0.5 text-slate-500 dark:text-slate-400">建议：{d.advice}</div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile icon={Cpu} label="CPU 总占用" value={`${resources.cpu.total_pct.toFixed(1)}%`}
          sub={`${resources.cpu.core_pcts.length} 核心 · ${resources.cpu.freq_mhz ? `${resources.cpu.freq_mhz} MHz` : '频率未读取'}`} />
        <MetricTile icon={MemoryStick} label="内存占用" value={`${memPct.toFixed(1)}%`}
          sub={`已用 ${formatBytes(resources.memory.used_bytes)} / ${formatBytes(resources.memory.total_bytes)}`} />
        <MetricTile icon={HardDrive} label="磁盘剩余" value={`${diskFreePct.toFixed(1)}%`}
          sub={`读 ${formatRate(resources.disk.read_bytes_per_sec)} · 写 ${formatRate(resources.disk.write_bytes_per_sec)}`} />
        <MetricTile icon={Wifi} label="网络速率" value={`↓ ${formatRate(resources.network.rx_bytes_per_sec)}`}
          sub={`↑ ${formatRate(resources.network.tx_bytes_per_sec)}`} />
      </div>

      <div>
        <div className="mb-2 flex items-center gap-1.5 panel-title"><AlertTriangle size={14} /> 关键异常提醒</div>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {health.anomaly_cards.map((card) => (
            <div key={card.id} className="panel p-3.5">
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <span className="text-sm font-medium text-slate-800 dark:text-slate-100">{card.title}</span>
                <div className="flex items-center gap-1.5">
                  {card.metric && <span className="muted tabular-nums">{card.metric}</span>}
                  <RiskBadge level={card.level} />
                </div>
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">依据：{card.evidence}</p>
              <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">建议：{card.advice}</p>
            </div>
          ))}
        </div>
      </div>

      <ProcessTable processes={top_processes} compact />

      <div className="muted flex flex-wrap gap-4">
        <span>采样间隔：{sample_status.interval_secs} 秒</span>
        <span>累计样本：{sample_status.sample_count}</span>
        <span>最近采样：{formatDateTime(sample_status.last_sample_at)}</span>
        {sample_status.collector_error && <span className="text-rose-600">采集异常：{sample_status.collector_error}</span>}
      </div>
    </div>
  );
}
