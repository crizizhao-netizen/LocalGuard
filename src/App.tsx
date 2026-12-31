import { useEffect, useRef, useState } from 'react';
import {
  Activity, Bell, Globe, HardDrive, LayoutDashboard, ListTree, Moon, Settings, Shield, Sun, Eye,
  type LucideIcon,
} from 'lucide-react';
import { isPermissionGranted, requestPermission, sendNotification } from '@tauri-apps/plugin-notification';
import { api } from './api/tauri';
import { Dashboard } from './pages/Dashboard';
import { Resources } from './pages/Resources';
import { Network } from './pages/Network';
import { Privacy } from './pages/Privacy';
import { Alerts } from './pages/Alerts';
import { Settings as SettingsPage } from './pages/Settings';
import { StartupBaseline } from './pages/StartupBaseline';
import { Maintenance } from './pages/Maintenance';

interface NavItem {
  id: string;
  label: string;
  icon: LucideIcon;
}

const NAV: NavItem[] = [
  { id: 'dashboard', label: '总览', icon: LayoutDashboard },
  { id: 'resources', label: '资源监控', icon: Activity },
  { id: 'network', label: '数据去向', icon: Globe },
  { id: 'privacy', label: '监控检测', icon: Eye },
  { id: 'startup', label: '启动项与基线', icon: ListTree },
  { id: 'maintenance', label: '数据维护', icon: HardDrive },
  { id: 'alerts', label: '告警与日志', icon: Bell },
  { id: 'settings', label: '设置', icon: Settings },
];

const NOTIFY_COOLDOWN_MS = 600_000; // 本地桌面通知额外冷却，避免连续告警刷屏

export default function App() {
  const [active, setActive] = useState('dashboard');
  const [dark, setDark] = useState(() => document.documentElement.classList.contains('dark'));
  const [isAdmin, setIsAdmin] = useState<boolean | null>(null);
  const desktopNotifications = useRef(false);
  const seenDangerIds = useRef<Set<number>>(new Set());
  const lastNotifyAt = useRef<Record<string, number>>({});
  const seeded = useRef(false);

  useEffect(() => {
    let cancelled = false;
    api.getSettings().then((s) => {
      if (cancelled) return;
      setIsAdmin(s.is_admin);
      desktopNotifications.current = s.desktop_notifications;
    }).catch(() => setIsAdmin(null));

    // 高风险告警本地桌面通知：仅对启动后新增的 danger 告警推送，受设置开关与冷却限制
    async function pollDangerAlerts() {
      try {
        const res = await api.listAlertsFiltered(50, 'danger');
        if (cancelled) return;
        const alerts = res.alerts;
        if (!seeded.current) {
          seeded.current = true;
          alerts.forEach((a) => seenDangerIds.current.add(a.id));
          return;
        }
        const fresh = alerts.filter((a) => !seenDangerIds.current.has(a.id));
        alerts.forEach((a) => seenDangerIds.current.add(a.id));
        if (!desktopNotifications.current || fresh.length === 0) return;
        let granted = await isPermissionGranted();
        if (!granted) {
          granted = (await requestPermission()) === 'granted';
        }
        if (!granted) return;
        const now = Date.now();
        for (const alert of fresh.slice(0, 3)) {
          if (now - (lastNotifyAt.current[alert.rule_id] ?? 0) < NOTIFY_COOLDOWN_MS) continue;
          lastNotifyAt.current[alert.rule_id] = now;
          await sendNotification({
            title: `LocalGuard 高风险 · ${alert.title}`,
            body: alert.evidence,
          });
        }
      } catch {
        // 通知能力不可用时静默降级，不影响主界面
      }
    }
    void pollDangerAlerts();
    const timer = window.setInterval(() => void pollDangerAlerts(), 10_000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, []);

  function toggleTheme() {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle('dark', next);
    localStorage.setItem('localguard-theme', next ? 'dark' : 'light');
  }

  const current = NAV.find((n) => n.id === active)!;

  return (
    <div className="flex h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <aside className="flex w-56 shrink-0 flex-col border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center gap-2.5 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-teal-600 text-white">
            <Shield size={18} />
          </div>
          <div>
            <div className="text-sm font-semibold leading-tight">LocalGuard</div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">本地系统安全监测</div>
          </div>
        </div>
        <nav className="flex-1 space-y-0.5 overflow-y-auto p-2">
          {NAV.map((item) => {
            const Icon = item.icon;
            const selected = active === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActive(item.id)}
                className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs transition-colors ${
                  selected
                    ? 'bg-sky-50 font-medium text-sky-700 dark:bg-sky-500/10 dark:text-sky-300'
                    : 'text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon size={15} />
                  {item.label}
                </span>
              </button>
            );
          })}
        </nav>
        <div className="border-t border-slate-200 p-3 text-[11px] text-slate-500 dark:border-slate-800 dark:text-slate-400">
          <div className="flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
            100% 本地运行 · 零遥测
          </div>
          <div className="mt-1">v1.0.0 · 正式版</div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-12 shrink-0 items-center justify-between border-b border-slate-200 bg-white px-6 dark:border-slate-800 dark:bg-slate-900">
          <div className="text-xs text-slate-500 dark:text-slate-400">{current.label}</div>
          <div className="flex items-center gap-3">
            <span className={isAdmin === true ? 'chip-warning' : 'chip-normal'}>
              {isAdmin === null ? '权限检测中' : isAdmin ? '管理员权限' : '普通权限'}
            </span>
            <button
              onClick={toggleTheme}
              title="切换深浅色主题"
              className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
            >
              {dark ? <Sun size={16} /> : <Moon size={16} />}
            </button>
          </div>
        </header>
        <main className="flex-1 overflow-y-auto p-6">
          {active === 'dashboard' && <Dashboard />}
          {active === 'resources' && <Resources dark={dark} />}
          {active === 'network' && <Network />}
          {active === 'privacy' && <Privacy />}
          {active === 'startup' && <StartupBaseline />}
          {active === 'maintenance' && <Maintenance />}
          {active === 'alerts' && <Alerts />}
          {active === 'settings' && <SettingsPage dark={dark} onToggleTheme={toggleTheme} />}
        </main>
      </div>
    </div>
  );
}
