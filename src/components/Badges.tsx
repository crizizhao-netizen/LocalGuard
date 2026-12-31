import type { CapabilityInfo, Confidence, RiskLevel } from '../types';

const levelMap: Record<RiskLevel, { label: string; cls: string }> = {
  normal: { label: '正常', cls: 'chip-normal' },
  warning: { label: '提醒', cls: 'chip-warning' },
  danger: { label: '高风险', cls: 'chip-danger' },
};

export function RiskBadge({ level }: { level: RiskLevel }) {
  const item = levelMap[level];
  return <span className={item.cls}>{item.label}</span>;
}

export function CapabilityBadge({ info }: { info: CapabilityInfo }) {
  if (info.status === 'full') return <span className="chip-normal">已检测</span>;
  if (info.status === 'limited') {
    return (
      <span className="chip-warning" title={info.reason ?? undefined}>
        部分可用
      </span>
    );
  }
  return (
    <span className="chip-info" title={info.reason ?? undefined}>
      {info.reason ?? '当前系统不支持'}
    </span>
  );
}

const confidenceMap: Record<Confidence, { label: string; cls: string }> = {
  high: { label: '置信度 高', cls: 'chip-info' },
  medium: { label: '置信度 中', cls: 'chip-warning' },
  low: { label: '置信度 低', cls: 'chip-info' },
};

export function ConfidenceBadge({ confidence }: { confidence: Confidence }) {
  const item = confidenceMap[confidence];
  return <span className={item.cls}>{item.label}</span>;
}

export function CapabilityNotice({ info, title }: { info: CapabilityInfo; title?: string }) {
  return (
    <div className={`rounded-lg border px-3 py-2 text-xs ${
      info.status === 'full'
        ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900 dark:bg-emerald-500/10 dark:text-emerald-300'
        : 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-900 dark:bg-amber-500/10 dark:text-amber-300'
    }`}>
      {title && <span className="font-medium">{title}：</span>}
      {info.status === 'full' ? (info.reason ?? '已检测') : (info.reason ?? '当前系统不支持或需要管理员权限')}
    </div>
  );
}
