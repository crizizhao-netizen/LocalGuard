import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api } from '../api/tauri';
import type { PrivacySnapshot } from '../types';
import { CapabilityNotice, ConfidenceBadge, RiskBadge } from '../components/Badges';
import { EmergencyPanel } from '../components/EmergencyPanel';
import { formatDateTime } from '../hooks/format';

function Panel({ title, count, children }: { title: string; count?: number; children: React.ReactNode }) {
  return (
    <div className="panel overflow-hidden">
      <div className="border-b border-slate-200/80 px-4 py-3 panel-title dark:border-slate-800">
        {title}{count !== undefined && <span className="muted ml-2">({count})</span>}
      </div>
      <div className="p-4">{children}</div>
    </div>
  );
}

export function Privacy() {
  const [emergency, setEmergency] = useState<{ pid: number | null; name: string; path: string | null } | null>(null);
  const [data, setData] = useState<PrivacySnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setData(await api.getPrivacySnapshot());
      setError(null);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 10000);
    return () => window.clearInterval(id);
  }, [load]);

  if (error) {
    return <div className="space-y-3"><h1 className="text-xl font-semibold">监控检测</h1>
      <div className="panel border-rose-300 p-3 text-xs text-rose-700 dark:border-rose-800 dark:text-rose-400">读取失败：{error}</div></div>;
  }
  if (!data) {
    return <div className="p-6 text-sm text-slate-500">正在审计远程会话、外设调用与监听暴露面…</div>;
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">是否有人监控检测</h1>
          <p className="muted">检测结果标注置信度与检测依据，不构成恶意判定 · {formatDateTime(data.collected_at)}</p>
        </div>
        <button onClick={() => void load()} className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"><RefreshCw size={14} /></button>
      </div>

      <div className="grid gap-2 lg:grid-cols-2">
        <CapabilityNotice title="远程会话 (WTS)" info={data.remote_sessions_capability} />
        <CapabilityNotice title="离线远控特征规则" info={data.remote_rules_status} />
        <CapabilityNotice title="摄像头/麦克风调用" info={data.devices.consent_capability} />
        <CapabilityNotice title="屏幕录制判定" info={data.devices.screen_capture_capability} />
        <CapabilityNotice title="SMB 共享目录" info={data.shares_capability} />
        <CapabilityNotice title="安全与登录事件" info={data.events_capability} />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="当前远程会话" count={data.remote_sessions.length}>
          {data.remote_sessions.length === 0 ? <p className="muted">未检测到会话记录（或受权限限制，见上方说明）</p> : (
            <div className="space-y-2">
              {data.remote_sessions.map((s) => (
                <div key={s.session_id} className="rounded-lg bg-slate-50 p-2.5 text-xs dark:bg-slate-800/60">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">会话 {s.session_id}</span>
                    <span className={s.is_remote ? 'chip-warning' : 'chip-normal'}>{s.is_remote ? '远程' : '本地'}</span>
                    <span className="muted">{s.state} · {s.protocol}</span>
                  </div>
                  <div className="muted mt-1">用户：{s.username ?? '—'} · 客户端：{s.client_name ?? '—'}</div>
                  <div className="muted mt-1">依据：{s.evidence}</div>
                </div>
              ))}
            </div>
          )}
        </Panel>

        <Panel title="摄像头 / 麦克风调用" >
          <div className="space-y-2 text-xs">
            <div><span className="font-medium">正在调用摄像头：</span>{data.devices.webcam_active.length ? data.devices.webcam_active.join('、') : '未检测到活动调用'}</div>
            <div><span className="font-medium">近期调用摄像头：</span>{data.devices.webcam_recent.length ? data.devices.webcam_recent.join('；') : '无记录'}</div>
            <div><span className="font-medium">正在调用麦克风：</span>{data.devices.microphone_active.length ? data.devices.microphone_active.join('、') : '未检测到活动调用'}</div>
            <div><span className="font-medium">近期调用麦克风：</span>{data.devices.microphone_recent.length ? data.devices.microphone_recent.join('；') : '无记录'}</div>
            <p className="muted border-t border-slate-100 pt-2 dark:border-slate-800">{data.devices.screen_capture_note}</p>
          </div>
        </Panel>
      </div>

      <Panel title="远程控制 / 屏幕共享特征匹配" count={data.remote_tools.length + data.remote_services.length}>
        {(data.remote_tools.length + data.remote_services.length) === 0 ? (
          <p className="muted">未匹配到规则库中的远控/录屏进程或服务</p>
        ) : (
          <div className="space-y-2">
            {[...data.remote_tools, ...data.remote_services].map((m, i) => (
              <div key={`${m.rule_id}-${i}`} className="rounded-lg bg-slate-50 p-2.5 text-xs dark:bg-slate-800/60">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-slate-800 dark:text-slate-100">{m.name}</span>
                  <ConfidenceBadge confidence={m.confidence} />
                  <span className="chip-info">{m.matched_kind === 'service' ? '系统服务' : '进程'}</span>
                  <span className="muted">{m.matched_name}</span>
                </div>
                {m.path && <div className="muted mt-1 break-all font-mono">{m.path}</div>}
                <div className="mt-1 text-slate-600 dark:text-slate-300">依据：{m.evidence}</div>
                <div className="text-slate-600 dark:text-slate-300">建议：{m.advice}</div>
                {m.path && (
                  <button onClick={() => setEmergency({ pid: null, name: m.name, path: m.path })}
                    className="mt-1.5 text-[11px] text-rose-600 hover:underline dark:text-rose-400">
                    核查签名 / 创建出站阻断
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </Panel>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="开放监听端口" count={data.open_ports.length}>
          {data.open_ports.length === 0 ? <p className="muted">未枚举到监听端口</p> : (
            <div className="max-h-80 space-y-1.5 overflow-y-auto">
              {data.open_ports.map((p, i) => (
                <div key={`${p.pid}-${p.local_addr}-${p.local_port}-${i}`} className="rounded-lg bg-slate-50 p-2 text-xs dark:bg-slate-800/60">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-mono font-medium">{p.local_addr}:{p.local_port}</span>
                    <span className="muted">{p.protocol} · {p.process_name} ({p.pid})</span>
                    <RiskBadge level={p.risk} /><ConfidenceBadge confidence={p.confidence} />
                  </div>
                  <div className="muted mt-1">{p.exposure} · 依据：{p.evidence} · 建议：{p.advice}</div>
                  {p.pid > 0 && (
                    <button onClick={() => setEmergency({ pid: p.pid, name: p.process_name, path: null })}
                      className="mt-1 text-[11px] text-rose-600 hover:underline dark:text-rose-400">应急处置</button>
                  )}
                </div>
              ))}
            </div>
          )}
        </Panel>

        <Panel title="SMB 本地共享目录" count={data.shares.length}>
          {data.shares.length === 0 ? <p className="muted">未检测到共享目录（或受权限限制，见上方说明）</p> : (
            <div className="space-y-2">
              {data.shares.map((s) => (
                <div key={s.name} className="rounded-lg bg-slate-50 p-2.5 text-xs dark:bg-slate-800/60">
                  <div className="font-medium">{s.name}</div>
                  <div className="muted break-all font-mono">{s.path || '—'}</div>
                  {s.description && <div className="muted">{s.description}</div>}
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      <Panel title="安全与登录事件时间线" count={data.events.length}>
        {data.events.length === 0 ? (
          <p className="muted">无可读事件（无管理员权限时会明确标注，不会以模拟事件填充）</p>
        ) : (
          <div className="max-h-72 space-y-1.5 overflow-y-auto">
            {data.events.map((e, i) => (
              <div key={`${e.ts}-${e.event_id}-${i}`} className="flex flex-wrap items-start justify-between gap-2 rounded-lg bg-slate-50 p-2 text-xs dark:bg-slate-800/60">
                <div>
                  <div className="flex items-center gap-2"><span className="font-medium">{e.title}</span><RiskBadge level={e.level} /><span className="muted">ID {e.event_id}</span></div>
                  <div className="muted mt-1">{e.evidence}</div>
                </div>
                <span className="muted tabular-nums">{formatDateTime(e.ts)}</span>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel title="基础启发式风险提示" count={data.heuristics.length}>
        {data.heuristics.length === 0 ? <p className="muted">未发现无签名监听进程等启发式提示</p> : (
          <div className="space-y-2">
            {data.heuristics.map((h) => (
              <div key={h.id} className="rounded-lg bg-slate-50 p-2.5 text-xs dark:bg-slate-800/60">
                <div className="flex flex-wrap items-center gap-2"><span className="font-medium">{h.title}</span><RiskBadge level={h.level} /><ConfidenceBadge confidence={h.confidence} /></div>
                <div className="mt-1 text-slate-600 dark:text-slate-300">依据：{h.evidence}</div>
                <div className="text-slate-600 dark:text-slate-300">建议：{h.advice}</div>
              </div>
            ))}
          </div>
        )}
      </Panel>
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
