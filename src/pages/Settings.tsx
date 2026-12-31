import { useCallback, useEffect, useState } from 'react';
import { open as openDialog } from '@tauri-apps/plugin-dialog';
import { isPermissionGranted, requestPermission } from '@tauri-apps/plugin-notification';
import { FolderOpen, Moon, RefreshCw, ShieldAlert, Sun } from 'lucide-react';
import { api } from '../api/tauri';
import type { DataDirChangeResult, GeoIpStatus, SettingsInfo, TraySettingsInfo } from '../types';
import { CapabilityBadge } from '../components/Badges';
import { formatBytes } from '../hooks/format';

interface Props {
  dark: boolean;
  onToggleTheme: () => void;
}

export function Settings({ dark, onToggleTheme }: Props) {
  const [settings, setSettings] = useState<SettingsInfo | null>(null);
  const [tray, setTray] = useState<TraySettingsInfo | null>(null);
  const [geoStatus, setGeoStatus] = useState<GeoIpStatus | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [dirInput, setDirInput] = useState('');
  const [migrate, setMigrate] = useState(true);
  const [confirmDir, setConfirmDir] = useState<{ path: string; migrate: boolean } | null>(null);
  const [geoInput, setGeoInput] = useState('');

  const load = useCallback(async () => {
    try {
      const [s, t] = await Promise.all([api.getSettings(), api.getTraySettings()]);
      setSettings(s);
      setTray(t);
      setDirInput(s.bootstrap_data_dir ?? s.effective_data_dir);
      setGeoInput(s.geoip_path ?? '');
      const snap = await api.getNetworkSnapshot();
      setGeoStatus(snap.geoip);
      setError(null);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  async function changeInterval(secs: number) {
    setBusy(true);
    try { await api.setSampleInterval(secs); await load(); setMessage(`采样间隔已调整为 ${secs} 秒`); }
    catch (e) { setError(String(e)); } finally { setBusy(false); }
  }

  async function changeRetention(days: number) {
    setBusy(true);
    try { await api.setRetentionDays(days); await load(); setMessage(`数据保留周期已调整为 ${days} 天，并已清理超期记录`); }
    catch (e) { setError(String(e)); } finally { setBusy(false); }
  }

  async function elevate() {
    setBusy(true);
    try { setMessage(await api.requestElevate()); }
    catch (e) { setError(String(e)); } finally { setBusy(false); }
  }

  async function pickDataDir() {
    try {
      const selected = await openDialog({ directory: true, multiple: false, title: '选择本地数据目录' });
      if (typeof selected === 'string' && selected) setDirInput(selected);
    } catch (e) { setError(String(e)); }
  }

  async function pickGeoipFile() {
    try {
      const selected = await openDialog({
        multiple: false,
        title: '选择离线 GeoIP 数据库',
        filters: [{ name: '离线 GeoIP (.mmdb / .json)', extensions: ['mmdb', 'json'] }],
      });
      if (typeof selected === 'string' && selected) setGeoInput(selected);
    } catch (e) { setError(String(e)); }
  }

  async function submitDataDir() {
    if (!confirmDir) return;
    setBusy(true);
    try {
      const res: DataDirChangeResult = await api.setDataDir(confirmDir.path, confirmDir.migrate);
      setConfirmDir(null);
      setMessage(res.message);
      await load();
    } catch (e) { setConfirmDir(null); setError(String(e)); } finally { setBusy(false); }
  }

  async function restoreDefault() {
    setBusy(true);
    try {
      const res = await api.resetDataDir();
      setMessage(res.message);
      await load();
    } catch (e) { setError(String(e)); } finally { setBusy(false); }
  }

  async function saveGeoip(path: string | null) {
    setBusy(true);
    try {
      const status = await api.setGeoipPath(path);
      setGeoStatus(status);
      setMessage(`离线 GeoIP 配置已更新：${status.reason ?? ''}`);
      await load();
    } catch (e) { setError(String(e)); } finally { setBusy(false); }
  }

  async function reloadRules() {
    setBusy(true);
    try {
      const res = await api.reloadRemoteRules();
      setMessage(`已重载 ${res.rules_count} 条离线特征规则（${res.source}${res.is_builtin ? '，内置' : ''}）`);
      await load();
    } catch (e) { setError(String(e)); } finally { setBusy(false); }
  }

  async function updateTray(closeToTray: boolean, desktopNotifications: boolean) {
    setBusy(true);
    try {
      if (desktopNotifications) {
        let granted = await isPermissionGranted();
        if (!granted) granted = (await requestPermission()) === 'granted';
        if (!granted) setError('桌面通知权限未授予，应用内告警仍可正常查看');
      }
      await api.setTraySettings(closeToTray, desktopNotifications);
      setMessage(`托盘行为已更新：关闭窗口时${closeToTray ? '最小化到托盘' : '直接退出'}；桌面通知${desktopNotifications ? '开启' : '关闭'}`);
      await load();
    } catch (e) { setError(String(e)); } finally { setBusy(false); }
  }

  async function toggleSampling() {
    if (!tray) return;
    setBusy(true);
    try {
      await api.setSamplingPaused(!tray.sampling_paused);
      setMessage(tray.sampling_paused ? '后台采样已恢复' : '后台采样已暂停');
      await load();
    } catch (e) { setError(String(e)); } finally { setBusy(false); }
  }

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">设置</h1>
        <p className="muted">本地运行参数、离线规则与数据目录 · 所有配置仅保存于本机</p>
      </div>
      {error && <div className="panel border-rose-300 p-3 text-xs text-rose-700 dark:border-rose-800 dark:text-rose-400">{error}</div>}
      {message && <div className="panel border-sky-300 p-3 text-xs text-sky-700 dark:border-sky-800 dark:text-sky-400">{message}</div>}

      <div className="panel p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="panel-title">本地数据目录</div>
          {settings?.env_override && <span className="chip-warning">受环境变量 LOCALGUARD_DATA_DIR 覆盖（最高优先级）</span>}
        </div>
        <div className="grid gap-2 text-xs sm:grid-cols-2">
          <div>
            <div className="muted">当前实际生效路径（只读）</div>
            <div className="mt-1 break-all font-mono text-slate-800 dark:text-slate-200">{settings?.effective_data_dir ?? '读取中…'}</div>
          </div>
          <div>
            <div className="muted">数据库文件大小（只读）</div>
            <div className="mt-1 font-mono text-slate-800 dark:text-slate-200">{formatBytes(settings?.db_size_bytes ?? 0)}</div>
          </div>
        </div>
        <div className="flex flex-wrap items-end gap-2">
          <div className="min-w-[280px] flex-1">
            <div className="muted mb-1">新目录路径（绝对路径）</div>
            <input value={dirInput} onChange={(e) => setDirInput(e.target.value)} placeholder="例如 D:\LocalGuardData"
              className="w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-900" />
          </div>
          <button onClick={() => void pickDataDir()} className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-800">
            <FolderOpen size={13} /> 选择文件夹
          </button>
          <button disabled={busy || !dirInput.trim()} onClick={() => setConfirmDir({ path: dirInput.trim(), migrate })}
            className="rounded-md bg-slate-900 px-3 py-1.5 text-xs text-white disabled:opacity-40 dark:bg-slate-100 dark:text-slate-900">
            修改目录
          </button>
          <button disabled={busy} onClick={() => void restoreDefault()}
            className="rounded-md border border-slate-200 px-2.5 py-1.5 text-xs hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:hover:bg-slate-800">
            恢复默认目录
          </button>
        </div>
        <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
          <input type="checkbox" checked={migrate} onChange={(e) => setMigrate(e.target.checked)} />
          迁移现有数据到新目录（WAL checkpoint + 原子复制 + SHA-256 校验）
        </label>
        <div className="rounded-lg bg-slate-50 p-2.5 text-[11px] text-slate-500 dark:bg-slate-800/60 dark:text-slate-400">
          配置优先级：LOCALGUARD_DATA_DIR 环境变量 &gt; 固定配置目录 bootstrap.json &gt; 默认 %APPDATA%\LocalGuard。目标目录须为绝对路径、非系统关键目录且可写。
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="panel p-4 space-y-4">
          <div className="panel-title">采集与数据保留</div>
          <div>
            <div className="muted mb-2">后台采样频率（实时资源与历史指标）</div>
            <div className="flex flex-wrap gap-2">
              {[1, 2, 5, 10, 30].map((s) => (
                <button key={s} disabled={busy || !settings} onClick={() => void changeInterval(s)}
                  className={`rounded-md border px-3 py-1 text-xs disabled:opacity-50 ${settings?.interval_secs === s
                    ? 'border-sky-500 bg-sky-50 text-sky-700 dark:bg-sky-500/10 dark:text-sky-300'
                    : 'border-slate-200 text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800'}`}>
                  {s} 秒
                </button>
              ))}
            </div>
          </div>
          <div>
            <div className="muted mb-2">本地采集数据保留周期（超期自动清理）</div>
            <div className="flex flex-wrap gap-2">
              {[7, 30, 90, 180].map((d) => (
                <button key={d} disabled={busy || !settings} onClick={() => void changeRetention(d)}
                  className={`rounded-md border px-3 py-1 text-xs disabled:opacity-50 ${settings?.retention_days === d
                    ? 'border-sky-500 bg-sky-50 text-sky-700 dark:bg-sky-500/10 dark:text-sky-300'
                    : 'border-slate-200 text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800'}`}>
                  {d} 天
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="panel p-4 space-y-4">
          <div className="panel-title">外观与隐私原则</div>
          <div className="flex items-center justify-between">
            <div>
              <div className="text-sm text-slate-700 dark:text-slate-200">界面主题</div>
              <div className="muted">深色 / 浅色一键切换，偏好仅存本地</div>
            </div>
            <button onClick={onToggleTheme}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs text-slate-700 dark:border-slate-700 dark:text-slate-200">
              {dark ? <Sun size={14} /> : <Moon size={14} />}{dark ? '切换浅色' : '切换深色'}
            </button>
          </div>
          <div className="rounded-lg bg-emerald-50 p-3 text-xs text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-300">
            绝对本地化：采集、分析、告警与日志全部在本机完成；不含任何 HTTP 客户端或第三方统计 SDK；离线 GeoIP 与远控规则均从本地文件读取，不联网查询。
          </div>
        </div>
      </div>

      <div className="panel p-4 space-y-3">
        <div className="panel-title">离线规则与 GeoIP 数据库</div>
        <div>
          <div className="muted mb-1">离线 GeoIP 路径（.mmdb 或自定义 .json，留空表示仅区分内网/公网）</div>
          <div className="flex flex-wrap gap-2">
            <input value={geoInput} onChange={(e) => setGeoInput(e.target.value)} placeholder="未配置"
              className="min-w-[280px] flex-1 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-900" />
            <button onClick={() => void pickGeoipFile()} className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs dark:border-slate-700"><FolderOpen size={13} /> 选择文件</button>
            <button disabled={busy} onClick={() => void saveGeoip(geoInput.trim() || null)} className="rounded-md bg-sky-600 px-3 py-1.5 text-xs text-white disabled:opacity-50">保存</button>
            <button disabled={busy} onClick={() => { setGeoInput(''); void saveGeoip(null); }} className="rounded-md border border-slate-200 px-2.5 py-1.5 text-xs dark:border-slate-700">清除</button>
          </div>
          {geoStatus && <p className="muted mt-1.5">{geoStatus.reason ?? '已加载'}（类型：{geoStatus.database_type}）</p>}
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-3 dark:border-slate-800">
          <div className="text-xs">
            <div className="font-medium text-slate-700 dark:text-slate-200">远控特征规则文件</div>
            <div className="muted break-all font-mono">{settings?.remote_rules_path ?? '读取中…'}</div>
          </div>
          <button disabled={busy} onClick={() => void reloadRules()}
            className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-3 py-1.5 text-xs hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800">
            <RefreshCw size={13} /> 重载本地规则
          </button>
        </div>
      </div>

      <div className="panel p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="panel-title">系统托盘与桌面通知</div>
          {tray && <CapabilityBadge info={tray.tray_capability} />}
        </div>
        <div className="grid gap-3 text-xs sm:grid-cols-2">
          <label className="flex items-start gap-2 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
            <input type="checkbox" checked={tray?.close_to_tray ?? true} disabled={busy || !tray}
              onChange={(e) => void updateTray(e.target.checked, tray?.desktop_notifications ?? true)} />
            <span><strong>关闭窗口时最小化到托盘</strong><br /><span className="muted">取消勾选则关闭窗口直接退出；托盘右键菜单提供实时摘要、打开主窗口、暂停/恢复采样与退出。</span></span>
          </label>
          <label className="flex items-start gap-2 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
            <input type="checkbox" checked={tray?.desktop_notifications ?? true} disabled={busy || !tray}
              onChange={(e) => void updateTray(tray?.close_to_tray ?? true, e.target.checked)} />
            <span><strong>高风险告警桌面通知</strong><br /><span className="muted">默认开启，受本地告警规则的冷却窗口限制；仅在本机弹出，不上传任何数据。</span></span>
          </label>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button disabled={busy || !tray} onClick={() => void toggleSampling()}
            className="rounded-md border border-slate-200 px-3 py-1.5 text-xs disabled:opacity-40 dark:border-slate-700">
            {tray?.sampling_paused ? '恢复后台采样' : '暂停后台采样'}
          </button>
          <button onClick={() => void api.showMainWindow()} className="rounded-md border border-slate-200 px-3 py-1.5 text-xs dark:border-slate-700">显示主窗口</button>
          <span className="muted text-xs">托盘指标每 5 秒更新一次（CPU / 内存 / 上下行速率）</span>
        </div>
      </div>

      <div className="panel p-4">
        <div className="mb-2 flex items-center gap-1.5 panel-title"><ShieldAlert size={15} /> 管理员权限说明</div>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="max-w-2xl text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            当前状态：<strong>{settings?.is_admin ? '管理员权限' : '普通权限'}</strong>。
            普通权限下安全事件日志、SMB 共享、逐连接字节统计等会明确标注「需要管理员权限」或「当前系统不支持」，不会以模拟值填充。
            提权将触发 Windows UAC 并启动新的管理员实例，日常监测仍建议以普通权限运行。
          </div>
          <button disabled={busy || settings?.is_admin}
            onClick={() => void elevate()}
            className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs text-white hover:bg-slate-700 disabled:opacity-40 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-white">
            以管理员身份启动
          </button>
        </div>
      </div>

      {confirmDir && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4" onClick={() => setConfirmDir(null)}>
          <div className="panel w-full max-w-lg bg-white p-5 shadow-xl dark:bg-slate-900" onClick={(e) => e.stopPropagation()}>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">确认修改本地数据目录</h3>
            <p className="mt-3 text-xs text-slate-600 dark:text-slate-300">
              目标目录：<span className="break-all font-mono">{confirmDir.path}</span>
            </p>
            <p className="mt-2 text-xs text-amber-700 dark:text-amber-400">
              修改将在<strong>重启软件后生效</strong>；旧目录数据不会自动删除，确认新目录数据无误后再自行清理。
              {confirmDir.migrate ? ' 将先执行 SQLite WAL checkpoint，再原子复制数据库并校验 SHA-256。' : ' 未勾选迁移，新目录将创建空白数据库。'}
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <button onClick={() => setConfirmDir(null)} className="rounded-md border border-slate-200 px-3 py-1.5 text-xs dark:border-slate-700">取消</button>
              <button disabled={busy} onClick={() => void submitDataDir()} className="rounded-md bg-slate-900 px-3 py-1.5 text-xs text-white disabled:opacity-50 dark:bg-slate-100 dark:text-slate-900">确认修改</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
