# LocalGuard

面向 Windows 10/11 的纯本地化系统监控、隐私安全检测与数据维护桌面软件（当前版本 **1.0.0 · 正式版**）。

**核心原则**：绝对本地化（Offline-First & Zero Telemetry）、低开销、真实数据优先。所有采集、分析、告警、日志与报告均在本机完成，不引入 HTTP 客户端或第三方统计 SDK；受权限或硬件限制无法检测的项通过 `CapabilityInfo { status, reason }` 明确标注 `limited / unsupported` 及原因，绝不使用模拟数据。导出的 HTML 报告自包含，无外链字体、脚本或样式。

## 当前进度

- [x] **阶段 1（架构与 MVP）**：Tauri 2 + SQLite 骨架、权限与能力矩阵、真实系统/资源/进程采集、总览、资源监控、基础进程详情与签名校验、设置
- [x] **阶段 2（数据去向 + 防监控检测 + 自定义数据目录）**：TCP/UDP 连接枚举与进程关联、离线 IP 归属、按进程聚合、白名单与审计导出；RDP/WTS 会话、远控特征规则、摄像头/麦克风占用、监听端口与 SMB 共享、安全事件审计、告警去重冷却与总览联动；数据目录自定义与迁移校验
- [x] **阶段 3（数据维护 + 启动项与基线对比 + 告警规则与应急处置 + 系统托盘）**：清理预览与安全边界、ZIP 快照备份与 SHA-256 校验恢复、哈希/大文件/重复文件只读扫描、S.M.A.R.T 探测、隐私擦除与离线报告；启动项枚举与启停回滚、基线快照与 diff；告警规则持久化、操作审计、应急处置抽屉；托盘常驻与本地桌面通知
- [x] **阶段 4（性能优化 + 双权限验证 + 安全终审 + 正式打包）**：原生 WinTrust 离线签名校验、内存签名缓存与限流并发、前端异步分批补齐；管理员/受限普通权限双模式实机探针；零外联与最小权限终审；52 项单元/实机测试 + 2 项双权限集成测试通过；生成 1.0.0 正式安装包

## 技术栈

- 桌面框架：Tauri 2（Rust 后端 + WebView），`capabilities/default.toml` 仅声明 `core:default`、`dialog:allow-open`、`notification:allow-is-permission-granted`、`notification:allow-request-permission`、`notification:allow-notify`；**无 `http`、`shell` 或任意 `fs` 权限**
- 前端：React 19 + TypeScript + Tailwind CSS + ECharts
- 采集：`sysinfo` 0.33、`windows` 0.58、WinSock `GetExtendedTcpTable`/`GetExtendedUdpTable`、WTS 会话 API、注册表只读枚举、**原生 WinTrust 离线签名校验**（`WinVerifyTrustEx` + `WTD_REVOKE_NONE`，禁止 CRL/OCSP 联网）、Windows 只读 `wevtutil` / PowerShell 查询（防火墙 / Defender / SMB 共享 / 物理磁盘）
- 离线归属：`maxminddb` 0.35（本地 `.mmdb`）与用户自定义 `.json` 前缀规则；未配置时仅区分回环/局域网/公网，绝不联网查询
- 存储：SQLite（`rusqlite` bundled，WAL 模式），10 张表（含 `alert_rules`）

## 环境要求

- Windows 10 / 11（x64），已安装 WebView2 Runtime 与 Microsoft C++ Build Tools
- Node.js ≥ 20、npm ≥ 10
- Rust ≥ 1.80（MSVC target `x86_64-pc-windows-msvc`）

> 本机 Rust 工具链位于 `%USERPROFILE%\.cargo\bin`，若未加入 PATH，请在终端临时添加：
> - Git Bash: `export PATH="$HOME/.cargo/bin:$PATH"`
> - PowerShell: `$env:Path += ";$env:USERPROFILE\.cargo\bin"`

## 本地运行与调试

```bash
cd G:/SystemUser/LocalGuard
npm install
npm run tauri:dev
```

前端单独热更新调试（不含 Rust IPC，界面会提示读取失败，属正常现象）：

```bash
npm run dev
```

## 构建与测试

```bash
npm run build                 # 前端类型检查 + 生产构建
cargo test --manifest-path src-tauri/Cargo.toml   # 52 项单元/实机测试 + 2 项双权限集成测试
npm run tauri build           # 生成 1.0.0 正式安装包（.exe / .msi）与免安装版
```

> `cargo test` 中的 `tests/dual_privilege.rs` 使用 `CreateRestrictedToken` + `ImpersonateLoggedOnUser` 在当前线程模拟标准用户令牌；为避免管理员高完整性 Temp 目录拦截数据库写入，测试会在 `C:\Users\Public` 下创建临时目录并授予 `Everyone:(OI)(CI)F` + Low 完整性标签，结束后自动清理。

## 高危操作闭环

所有写/删/改系统状态的动作（文件清理、备份恢复、安全覆写删除、清空全部历史、禁用/启用启动项、删除基线、结束/挂起/恢复进程、创建/撤销防火墙阻断）均遵循：

1. 前端 `ConfirmDialog` 二次确认，展示影响说明、回滚提示、目标与有效期；
2. Rust `TOKEN_STORE.issue()` 签发一次性确认令牌（180 秒，SHA-256 摘要，绑定动作与目标）；
3. 执行前 `verify()` 严格校验动作、目标与有效期，校验成功即销毁令牌；
4. `guard::audit()` 将操作人、目标、结果与回滚信息写入 `audit_log`（成功/失败均留痕）。

安全边界：清理仅允许 `%TEMP%`、`Windows\Temp`（仅顶层）、`data/cache`，跳过 10 分钟内修改的文件、符号链接/junction、系统关键路径与软件自身数据库/运行文件；安全覆写删除额外禁止 LocalGuard 数据目录与运行文件所在目录，并说明 SSD 磨损均衡/文件系统日志下不保证物理不可恢复；防火墙规则统一前缀 `LocalGuard_Block_`，参数白名单化。

## 阶段 3 功能说明

- **数据维护**：临时文件分类预览与勾选清理；带时间戳 ZIP 备份（先 `PRAGMA wal_checkpoint(TRUNCATE)`，附逐条目与归档 SHA-256 清单）；恢复前校验 ZIP 与 SHA-256、自动保留 `pre_restore_*.db` 安全副本，Windows 上数据库被占用时暂存为 `localguard.db.pending_restore` 并在下次启动时原子替换生效；SHA-256 生成/比对、大文件与重复文件（大小预筛 + SHA-256 精确匹配）只读扫描；S.M.A.R.T 只读探测；按保留天数清理/一键清空；CSV / JSON / 自包含 HTML 离线报告导出
- **启动项与基线**：HKCU/HKLM `Run`/`RunOnce`、用户/公共启动文件夹、计划任务与服务只读枚举；启动项禁用时原状态写入 `audit_log.detail` 供一键回滚；保存命名基线快照（进程、监听端口、启动项、服务、计划任务），与实时状态对比高亮新增/消失/变更/无签名可疑新增
- **告警与应急处置**：6 条内置规则持久化（启停、阈值、持续时间、冷却、等级），告警支持按等级/未读筛选与批量已读；`audit_log` 只读审计视图；进程详情、异常外联与防监控检测项中的应急抽屉支持打开目录、校验签名、复制 SHA-256、挂起/恢复/结束进程、创建/撤销出站阻断（均走高危闭环）
- **托盘常驻与通知**：关闭窗口默认最小化到托盘（可在「设置 → 系统托盘与桌面通知」改为直接退出）；托盘菜单显示实时 CPU/内存/上下行摘要，支持打开主窗口、暂停/恢复采样、退出；高风险告警在开关开启且授予权限后触发本地桌面通知，受规则冷却与 10 分钟本地冷却限制

## 阶段 4 性能优化与双权限验证

### 签名校验优化（启动项 + 服务）

- 旧路径：逐项调用 PowerShell `Get-AuthenticodeSignature`，启动项 + 316 个服务全量扫描耗时约 **117–123 秒**，且首屏阻塞。
- 新路径：原生 WinTrust 离线校验 + 内存签名缓存（键：`归一化路径 + 文件大小 + 修改时间`，上限 4096 条，超限淘汰半数旧条目）+ 限流并发（默认 4 线程，上限 8）；前端先展示快速清单，再按每批 30 项异步补齐签名并显示进度条，加载期间可正常浏览与操作。
- 实测对比（本机，15 个启动项 + 316 个服务）：

| 阶段 | 耗时 | 说明 |
|---|---:|---|
| 优化前完整扫描 | 117.14 s / 123.15 s | PowerShell 逐项启动进程，首屏阻塞 |
| 优化后快速清单 | **5.115 s** | 首次可交互，路径/状态/来源完整 |
| 冷签名补齐 | 20.974 s | 首次离线 WinTrust 校验，后台异步 |
| 缓存命中补齐 | **2 ms** | 同文件复用，几乎即时 |
| 缓存统计 | 62 条 / 命中 62 / 未命中 62 | 已签名启动项 11、已签名服务 265 |

- 常驻开销实测（后台采样线程 2 秒间隔）：8 线程、WorkingSet 约 41.1–41.2 MB、PrivateMemory 约 10.4–10.6 MB；约 1 分 49 秒内 CPU 累计从 0.8 s 增至 1.16 s，无线程堆积或内存持续增长。

### 普通权限 vs 管理员权限能力矩阵（实机探针）

`tests/dual_privilege.rs` 对同一套真实采集/维护路径在不同令牌下逐项对比：

| 能力 | 管理员 | 普通权限（受限令牌） | 降级说明 |
|---|---|---|---|
| 身份判定 / 资源 / 进程 | Full | Full | CPU/内存/进程列表真实可读 |
| SQLite 采样落库 / 告警规则 / 审计 | Full | Full | 普通用户可写数据目录 |
| TCP/UDP 连接枚举与进程关联 | Full | Full | 396 / 209 条真实连接 |
| 离线 GeoIP | Unsupported | Unsupported | 未导入库时仅区分内网/公网，绝不联网 |
| 逐连接字节统计 | Limited | Limited | 依赖 EStats 与管理员权限，不显示估算值 |
| 摄像头/麦克风 ConsentStore | Full | Full | 只读 HKCU/HKLM 注册表 |
| 防火墙 / Defender 状态 | Full | Limited* | 受限时附「需要管理员权限」原因 |
| 安全事件日志（wevtutil） | Full（60 条） | Limited* | 同上 |
| 计划任务 | Limited | Limited | 当前测试环境返回受限，不伪造任务 |
| S.M.A.R.T / CPU 温度 | Full / Unsupported | Full / Unsupported | 当前硬件不支持 `MSAcpi_ThermalZoneTemperature` |
| 清理预览 / ZIP 备份与校验 / `pending_restore` / HTML 自包含 | Full | Full | 备份恢复先保留安全副本，占用时下次启动生效 |
| 确认令牌一次性 / 重放 / 动作与目标不匹配拦截 | Full | Full | 全部拦截通过 |
| 启动项 / 服务 / 基线 diff | 15 / 316 / 检出 1 项无签名新增 | 15 / 316 / 检出 1 项 | 快速清单 + 异步签名 |

> \* 测试边界说明：受限令牌通过线程级 `ImpersonateLoggedOnUser` 注入，进程内 Win32/令牌判断均真实运行在普通权限下；由该线程派生的 PowerShell/wevtutil 子进程按 Windows `CreateProcess` 语义继承进程主令牌，故在模拟环境下这类子进程探针仍可能显示 `Full`。真实标准用户启动软件时子进程同为普通权限，能力通过 `CapabilityInfo::limited` 正确降级并附原因（受限 SID 探针阶段已实测到 `firewall/defender=Limited`）。

### 安全与隐私终审结论

- `Cargo.toml` / `package.json` / `tauri.conf.json` / `capabilities/default.toml`：零业务 HTTP 客户端、零遥测 SDK；仅声明 `core:default`、`dialog:allow-open` 与 3 项本地通知权限，无 `http` / `shell` / 任意 `fs`
- CSP 收紧为 `default-src 'self'; connect-src 'self' ws://localhost:1420; ...`，仅允许本机开发端口
- 前后端 IPC 名称与数量完全一致：**65 / 65**，且全部注册于 `generate_handler!`，无未白名单命令
- HTML 报告自包含测试确认无 `<script>`、`<link>`、`http://`、`https://`、`@import`
- 非测试代码 `unwrap()` / `expect()` / `panic!()` 已全部消除：修复 `collector/network.rs` 连接表解析、`maintenance/smart.rs` 温度解析、`lib.rs` 后台采样与预热线程启动及数据库初始化失败路径，异常均输出可读错误而非崩溃
- `data/` 无开发调试数据库，`rules/geoip/` 无测试垃圾文件

## 本地数据、目录迁移与权限

- 配置优先级：`LOCALGUARD_DATA_DIR` 环境变量（最高，兼容开发/便携场景） > 固定配置目录 `%APPDATA%\LocalGuard\bootstrap.json` 中的 `data_dir` > 默认 `%APPDATA%\LocalGuard`
- 「设置 → 本地数据目录」支持路径输入或原生文件夹选择器（`dialog:allow-open`），只读展示当前实际生效路径与数据库文件大小，并提供「恢复默认目录」
- 修改目录流程：绝对路径与非法字符/系统关键目录校验 → 自动创建并做临时文件写入与磁盘空间检测 → 可选迁移（checkpoint + 临时文件原子重命名复制 + SHA-256 与文件大小校验）→ 成功后写入 `bootstrap.json` 并记录 `audit_log`；失败时不修改配置，不影响当前运行；**修改在重启软件后生效**，旧目录数据不会自动删除
- 采样间隔默认 2 秒（可调 1–60 秒），本地数据默认保留 30 天（可调）

## 离线规则与能力边界（实机验证发现的真实限制）

- 离线 GeoIP：在「设置 → 离线规则与 GeoIP 数据库」选择 MaxMind `.mmdb` 或用户自定义 `.json`，全部本地读取；未配置时明确显示「未配置离线 GeoIP 库，仅区分内网/公网；不会联网查询」
- 远控特征规则：`rules/remote_tools.json` 为内置特征库，支持本地编辑后点击「重载本地规则」
- 逐连接字节统计：Windows `GetExtendedTcpTable`/`GetExtendedUdpTable` 不提供逐连接流量计数，界面通过 `CapabilityInfo::limited` 明确标注，不伪造数值
- S.M.A.R.T 温度：`Get-PhysicalDisk` 可读健康状态与容量，但当前测试硬件不支持 `MSAcpi_ThermalZoneTemperature`，温度字段留空并在能力与磁盘详情中说明
- 计划任务：当前测试环境 `Get-ScheduledTask` 返回受限，计划任务能力标注 `limited` 且列表为空，基线对比不伪造任务项
- 普通权限与管理员权限：推荐默认普通权限运行；安全事件日志、防火墙/Defender 状态、防火墙阻断、SMB 共享等在受限时标注 `limited` 及原因，可在「设置」中按需触发 UAC 提权；完整对比见「阶段 4 性能优化与双权限验证」
- 告警去重：规则启停与冷却窗口持久化于 `alert_rules` 表，同一 `rule_id` 在冷却期内只写一次；每条告警附置信度（高/中/低）、检测依据与建议操作

## 已注册 IPC 命令（65 个，最小白名单）

| 分组 | 数量 | 命令 |
|---|---:|---|
| 阶段 1 核心 | 10 | `get_dashboard`, `get_resources`, `get_processes`, `get_history`, `get_sample_status`, `set_sample_interval`, `get_settings`, `set_retention_days`, `request_elevate`, `verify_process_signature` |
| 数据去向 | 6 | `get_network_snapshot`, `list_whitelist`, `add_whitelist`, `remove_whitelist`, `export_connections`, `get_alerts` |
| 防监控检测 | 1 | `get_privacy_snapshot` |
| 本地配置与目录 | 4 | `set_data_dir`, `reset_data_dir`, `set_geoip_path`, `reload_remote_rules` |
| 数据维护 | 18 | `get_cleanup_preview`, `request_cleanup_token`, `execute_cleanup`, `list_backups`, `create_backup`, `verify_backup`, `request_restore_token`, `restore_backup`, `hash_file`, `scan_files`, `get_smart_status`, `get_maintenance_counts`, `purge_old_data`, `request_clear_history_token`, `clear_all_history`, `request_secure_delete_token`, `secure_delete_file`, `export_full_report` |
| 启动项与基线 | 9 | `get_startup_snapshot`, `verify_startup_signatures`, `request_startup_toggle_token`, `toggle_startup_item`, `list_baselines`, `save_baseline`, `compare_baseline`, `request_delete_baseline_token`, `delete_baseline` |
| 告警规则与审计 | 5 | `list_alerts`, `set_alerts_acknowledged`, `list_alert_rules`, `save_alert_rule`, `list_audit_logs` |
| 应急处置 | 8 | `request_emergency_token`, `open_in_explorer`, `terminate_process`, `suspend_process`, `resume_process`, `firewall_block_program`, `firewall_unblock_program`, `list_firewall_blocks` |
| 托盘与通知 | 4 | `get_tray_settings`, `set_tray_settings`, `set_sampling_paused`, `show_main_window` |

## 1.0.0 正式打包产物

由 `npm run tauri build` 在 Windows x64 本机生成（构建工具 WiX 3.14 / NSIS 3.13 通过 `TAURI_BUNDLER_TOOLS_GITHUB_MIRROR` 镜像下载并校验 SHA-256 后缓存于 `src-tauri/target/release/`）：

| 产物 | 路径 | 大小 | SHA-256 |
|---|---|---:|---|
| NSIS 安装包（推荐） | `src-tauri/target/release/bundle/nsis/LocalGuard_1.0.0_x64-setup.exe` | 2,682,988 B (2.56 MiB) | `9a7628d406bb32118c8d49ca5818d7f47c95d509acfb0882a686619f17af5231` |
| MSI 安装包 | `src-tauri/target/release/bundle/msi/LocalGuard_1.0.0_x64_en-US.msi` | 3,497,984 B (3.34 MiB) | `a679978705f8a6587da4dfe32ac3b0a6e4257640b5723a5cbd25197d0613bbfd` |
| 免安装主程序 | `src-tauri/target/release/localguard.exe` | 6,280,192 B (6.00 MiB) | `2983bded20580bedb0bee5403c70adb8b0b3864fa3a36bb13899e570fc84c1b9` |

> 安装包未内置任何开发数据库或测试文件；远控特征规则通过 `include_str!` 编入二进制，用户自定义规则可从 `%APPDATA%\LocalGuard\rules\` 或安装目录 `rules\` 覆盖加载。安装后需系统具备 WebView2 Runtime。

## 目录结构

```
src/                  React 前端（api / types / components / pages / hooks / styles）
src-tauri/src/        Rust 后端
  ├─ platform/        Windows 原生 API 与只读系统命令（mod / windows / other / signature_cache）
  ├─ collector/       系统资源、进程与网络连接采集（mod / network）
  ├─ security/        远控、外设、监听端口与共享、安全事件、启发式与冷却（mod / remote / devices / ports / events / engine）
  ├─ maintenance/     清理、备份恢复、完整性扫描、S.M.A.R.T、隐私擦除、离线报告
  ├─ engine/          健康与隐私评分、启动项与基线对比（health / baseline）
  ├─ commands/        白名单 IPC 命令（mod / network / privacy / config / maintenance / baseline / alerts / emergency / tray）
  ├─ db/              SQLite schema 与查询（schema.sql / mod.rs）
  ├─ guard.rs         一次性确认令牌与审计闭环
  ├─ tray.rs          托盘菜单与实时摘要
  ├─ config.rs        bootstrap.json、路径校验与数据迁移
  └─ state.rs / types.rs / error.rs / lib.rs
src-tauri/tests/dual_privilege.rs      管理员 / 受限普通权限双模式真实探针
src-tauri/capabilities/default.toml   最小 IPC 权限集
data/                 开发态数据目录（运行时默认使用 %APPDATA%\LocalGuard）
rules/                离线规则与 GeoIP 数据目录（remote_tools.json / geoip/）
```
