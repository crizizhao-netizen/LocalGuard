use chrono::Utc;
use serde::Serialize;

use crate::{
    error::{AppError, AppResult},
    types::{AlertItem, ConnectionItem, ExportResponse, HealthScore, ResourceSnapshot, SystemInfo},
};

#[derive(Debug, Clone, Serialize)]
pub struct MaintenanceRow {
    pub ts: String,
    pub action: String,
    pub target: String,
    pub bytes_affected: u64,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportPayload {
    pub generated_at: String,
    pub system: SystemInfo,
    pub resources: ResourceSnapshot,
    pub health: HealthScore,
    pub connections: Vec<ConnectionItem>,
    pub alerts: Vec<AlertItem>,
    pub maintenance: Vec<MaintenanceRow>,
}

fn csv_cell(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn csv_line(cells: &[String]) -> String {
    cells.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(",")
}

fn csv_header(cells: &[&str]) -> String {
    csv_line(&cells.iter().map(|s| s.to_string()).collect::<Vec<_>>())
}

pub fn build_csv(p: &ReportPayload) -> String {
    let mut out = String::from("\u{feff}"); // UTF-8 BOM，便于 Excel 正确识别中文
    out.push_str(&csv_header(&["区块", "字段1", "字段2", "字段3", "字段4", "字段5"]));
    out.push('\n');
    let summary_rows: Vec<Vec<String>> = vec![
        vec!["系统概览".into(), "操作系统".into(), p.system.os_name.clone(), p.system.os_version.clone(), p.system.os_build.clone(), p.system.username.clone()],
        vec!["系统概览".into(), "主机名".into(), p.system.hostname.clone(), format!("管理员={}", p.system.is_admin), "防火墙".into(),
             p.system.firewall_enabled.reason.clone().unwrap_or_else(|| format!("{:?}", p.system.firewall_enabled.status))],
        vec!["健康评分".into(), "总分".into(), p.health.total.to_string(), "性能".into(), p.health.performance.to_string(), format!("隐私 {}", p.health.privacy)],
    ];
    for row in &summary_rows {
        out.push_str(&csv_line(row));
        out.push('\n');
    }
    out.push_str(&csv_header(&["扣分项", "标签", "扣分", "等级", "检测依据", "建议操作"]));
    out.push('\n');
    for d in &p.health.deductions {
        out.push_str(&csv_line(&[
            "扣分项".into(), d.label.clone(), d.deduction.to_string(),
            format!("{:?}", d.level), d.evidence.clone(), d.advice.clone(),
        ]));
        out.push('\n');
    }
    out.push_str(&csv_header(&["异常卡片", "标题", "等级", "检测依据", "建议操作", "指标"]));
    out.push('\n');
    for c in &p.health.anomaly_cards {
        out.push_str(&csv_line(&[
            "异常卡片".into(), c.title.clone(), format!("{:?}", c.level),
            c.evidence.clone(), c.advice.clone(), c.metric.clone().unwrap_or_default(),
        ]));
        out.push('\n');
    }
    out.push_str(&csv_header(&["网络连接", "进程", "PID", "本地地址", "远程地址", "风险/依据"]));
    out.push('\n');
    for c in &p.connections {
        out.push_str(&csv_line(&[
            "网络连接".into(), c.process_name.clone(), c.pid.to_string(),
            format!("{}:{}", c.local_addr, c.local_port),
            format!("{}:{}", c.remote_addr, c.remote_port),
            format!("{:?} | {}", c.risk, c.evidence),
        ]));
        out.push('\n');
    }
    out.push_str(&csv_header(&["告警", "时间", "规则", "等级/置信度", "标题", "检测依据 / 建议"]));
    out.push('\n');
    for a in &p.alerts {
        out.push_str(&csv_line(&[
            "告警".into(), a.ts.clone(), a.rule_id.clone(),
            format!("{:?} / {:?}", a.level, a.confidence),
            a.title.clone(), format!("{} | {}", a.evidence, a.advice),
        ]));
        out.push('\n');
    }
    out.push_str(&csv_header(&["维护记录", "时间", "操作", "目标", "字节", "详情"]));
    out.push('\n');
    for m in &p.maintenance {
        out.push_str(&csv_line(&[
            "维护记录".into(), m.ts.clone(), m.action.clone(),
            m.target.clone(), m.bytes_affected.to_string(), m.detail.clone().unwrap_or_default(),
        ]));
        out.push('\n');
    }
    out
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut html = String::from("<table><thead><tr>");
    for h in headers {
        html.push_str(&format!("<th>{}</th>", esc(h)));
    }
    html.push_str("</tr></thead><tbody>");
    for r in rows {
        html.push_str("<tr>");
        for cell in r {
            html.push_str(&format!("<td>{}</td>", esc(cell)));
        }
        html.push_str("</tr>");
    }
    html.push_str("</tbody></table>");
    html
}

/// 生成自包含 HTML 离线报告：仅内联样式，无任何外链脚本/字体/样式或网络请求。
pub fn build_html(p: &ReportPayload) -> String {
    let mut html = String::from(
        "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>LocalGuard 离线运行报告</title><style>\
         :root{--bg:#f8fafc;--fg:#0f172a;--muted:#64748b;--line:#e2e8f0;--danger:#dc2626;--warn:#d97706;--ok:#059669}\
         *{box-sizing:border-box}body{margin:0;padding:24px;background:var(--bg);color:var(--fg);\
         font-family:-apple-system,BlinkMacSystemFont,\"Segoe UI\",\"Microsoft YaHei\",sans-serif;font-size:13px;line-height:1.55}\
         h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:24px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}\
         .muted{color:var(--muted)}.card{background:#fff;border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin:12px 0}\
         .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px 18px}\
         .score{font-size:34px;font-weight:700;color:var(--ok)}table{width:100%;border-collapse:collapse;background:#fff;font-size:12px}\
         th,td{border:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top;word-break:break-word}\
         th{background:#f1f5f9;color:#334155}.danger{color:var(--danger);font-weight:600}.warning{color:var(--warn);font-weight:600}\
         .normal{color:var(--ok)}footer{margin-top:28px;color:var(--muted);font-size:11px}</style></head><body>",
    );
    html.push_str(&format!("<h1>LocalGuard 离线运行报告</h1><p class=\"muted\">生成时间：{} · 100% 本地生成，不含任何外部资源引用</p>", esc(&p.generated_at)));

    html.push_str("<div class=\"card\"><h2>系统概览</h2><div class=\"grid\">");
    for (k, v) in [
        ("操作系统", format!("{} {} ({})", p.system.os_name, p.system.os_version, p.system.os_build)),
        ("主机名 / 用户", format!("{} / {}", p.system.hostname, p.system.username)),
        ("权限状态", if p.system.is_admin { "管理员" } else { "普通权限" }.into()),
        ("防火墙", p.system.firewall_enabled.reason.clone().unwrap_or_else(|| format!("{:?}", p.system.firewall_enabled.status))),
        ("Defender", p.system.defender_enabled.reason.clone().unwrap_or_else(|| format!("{:?}", p.system.defender_enabled.status))),
        ("CPU / 内存", format!("{:.1}% / {:.1}%", p.cpu_pct(), p.memory_pct())),
        ("采样时间", p.resources.collected_at.clone()),
    ] {
        html.push_str(&format!("<div><strong>{}</strong><br>{}</div>", esc(k), esc(&v)));
    }
    html.push_str("</div></div>");

    html.push_str(&format!(
        "<div class=\"card\"><h2>健康与隐私评分</h2><div class=\"score\">{:.0} / 100</div>\
         <p class=\"muted\">性能 {:.0} · 隐私安全 {:.0}</p>",
        p.health.total, p.health.performance, p.health.privacy
    ));
    html.push_str(&table(
        &["扣分项", "扣分", "等级", "检测依据", "建议操作"],
        &p.health.deductions.iter().map(|d| vec![
            d.label.clone(), format!("-{:.1}", d.deduction), format!("{:?}", d.level),
            d.evidence.clone(), d.advice.clone(),
        ]).collect::<Vec<_>>(),
    ));
    html.push_str("</div>");

    html.push_str("<h2>关键异常</h2>");
    html.push_str(&table(
        &["标题", "等级", "检测依据", "建议操作"],
        &p.health.anomaly_cards.iter().map(|c| vec![
            c.title.clone(), format!("{:?}", c.level), c.evidence.clone(), c.advice.clone(),
        ]).collect::<Vec<_>>(),
    ));

    html.push_str("<h2>网络外联审计（最近记录）</h2>");
    html.push_str(&table(
        &["进程", "PID", "本地", "远程", "协议/状态", "风险与依据"],
        &p.connections.iter().take(200).map(|c| vec![
            c.process_name.clone(), c.pid.to_string(),
            format!("{}:{}", c.local_addr, c.local_port),
            format!("{}:{}", c.remote_addr, c.remote_port),
            format!("{} / {}", c.protocol, c.state),
            format!("{:?} · {}", c.risk, c.evidence),
        ]).collect::<Vec<_>>(),
    ));

    html.push_str("<h2>告警时间线</h2>");
    html.push_str(&table(
        &["时间", "规则", "等级/置信度", "标题", "检测依据", "建议操作"],
        &p.alerts.iter().map(|a| vec![
            a.ts.clone(), a.rule_id.clone(), format!("{:?} / {:?}", a.level, a.confidence),
            a.title.clone(), a.evidence.clone(), a.advice.clone(),
        ]).collect::<Vec<_>>(),
    ));

    html.push_str("<h2>维护与操作记录</h2>");
    html.push_str(&table(
        &["时间", "操作", "目标", "字节", "详情"],
        &p.maintenance.iter().map(|m| vec![
            m.ts.clone(), m.action.clone(), m.target.clone(),
            m.bytes_affected.to_string(), m.detail.clone().unwrap_or_default(),
        ]).collect::<Vec<_>>(),
    ));
    html.push_str("<footer>LocalGuard · 纯本地离线报告 · 不含外链字体、脚本、样式或遥测</footer></body></html>");
    html
}

impl ReportPayload {
    fn cpu_pct(&self) -> f32 {
        self.resources.cpu.total_pct
    }
    fn memory_pct(&self) -> f64 {
        if self.resources.memory.total_bytes > 0 {
            self.resources.memory.used_bytes as f64 / self.resources.memory.total_bytes as f64 * 100.0
        } else {
            0.0
        }
    }
}

pub fn build_report(p: &ReportPayload, format: &str) -> AppResult<ExportResponse> {
    let stamp = Utc::now().format("%Y%m%d_%H%M%S");
    match format {
        "csv" => Ok(ExportResponse {
            filename: format!("LocalGuard_report_{stamp}.csv"),
            format: "csv".into(),
            content: build_csv(p),
            rows: p.connections.len() + p.alerts.len() + p.maintenance.len(),
        }),
        "json" => Ok(ExportResponse {
            filename: format!("LocalGuard_report_{stamp}.json"),
            format: "json".into(),
            content: serde_json::to_string_pretty(p)?,
            rows: p.connections.len() + p.alerts.len() + p.maintenance.len(),
        }),
        "html" => Ok(ExportResponse {
            filename: format!("LocalGuard_report_{stamp}.html"),
            format: "html".into(),
            rows: p.connections.len() + p.alerts.len() + p.maintenance.len(),
            content: build_html(p),
        }),
        _ => Err(AppError::InvalidArg("格式仅支持 csv / json / html".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ReportPayload {
        let now = Utc::now().to_rfc3339();
        ReportPayload {
            generated_at: now.clone(),
            system: SystemInfo {
                os_name: "Windows".into(), os_version: "11".into(), os_build: "22631".into(),
                arch: "x64".into(), hostname: "HOST".into(), username: "User".into(),
                uptime_secs: 100, boot_time: now.clone(), is_admin: false,
                firewall_enabled: crate::types::CapabilityInfo::full(),
                defender_enabled: crate::types::CapabilityInfo::full(),
                collected_at: now.clone(),
            },
            resources: ResourceSnapshot {
                collected_at: now.clone(),
                cpu: crate::types::CpuInfo { total_pct: 12.5, core_pcts: vec![12.5], freq_mhz: None, temperature_c: crate::types::CapabilityInfo::unsupported("无传感器") },
                memory: crate::types::MemoryInfo { total_bytes: 1000, used_bytes: 400, available_bytes: 600, swap_total_bytes: 0, swap_used_bytes: 0 },
                disk: crate::types::DiskInfo { total_bytes: 1000, used_bytes: 500, read_bytes_per_sec: 0, write_bytes_per_sec: 0 },
                network: crate::types::NetworkInfo { rx_bytes_per_sec: 0, tx_bytes_per_sec: 0, total_rx_bytes: 0, total_tx_bytes: 0 },
                gpu: crate::types::CapabilityInfo::unsupported("未启用"),
            },
            health: HealthScore { total: 90.0, performance: 95.0, privacy: 85.0, deductions: vec![], anomaly_cards: vec![] },
            connections: vec![],
            alerts: vec![],
            maintenance: vec![MaintenanceRow { ts: now.clone(), action: "cleanup".into(), target: "<script>alert(1)</script>".into(), bytes_affected: 12, detail: None }],
        }
    }

    #[test]
    fn html_report_is_self_contained_and_escapes_dynamic_text() {
        let html = build_html(&sample());
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("<link"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(!html.contains("@import"));
        assert!(html.contains("&lt;script&gt;"), "用户输入必须转义");
    }

    #[test]
    fn csv_and_json_export_are_valid() {
        let p = sample();
        let csv = build_csv(&p);
        assert!(csv.contains("系统概览"));
        let json = build_report(&p, "json").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json.content).unwrap();
        assert_eq!(parsed["health"]["total"], 90.0);
        assert!(build_report(&p, "xml").is_err());
    }
}
