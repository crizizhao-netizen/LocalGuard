pub mod baseline;

use crate::types::{AlertItem, AnomalyCard, CapabilityStatus, HealthScore, MetricPoint, ProcessInfo, ResourceSnapshot, RiskLevel, ScoreDeduction, SystemInfo};

fn deduction(id: impl Into<String>, label: impl Into<String>, deduction: f32, max_deduction: f32, level: RiskLevel, evidence: impl Into<String>, advice: impl Into<String>) -> ScoreDeduction {
    ScoreDeduction {
        id: id.into(),
        label: label.into(),
        deduction,
        max_deduction,
        level,
        evidence: evidence.into(),
        advice: advice.into(),
    }
}

fn card(id: impl Into<String>, level: RiskLevel, title: impl Into<String>, evidence: impl Into<String>, advice: impl Into<String>, metric: Option<String>) -> AnomalyCard {
    AnomalyCard { id: id.into(), level, title: title.into(), evidence: evidence.into(), advice: advice.into(), metric }
}

/// 可解释健康评分：性能分与隐私分各 100 起扣，总分为二者均值。
/// 纯函数，便于单元测试；所有扣分项均附检测依据与建议操作。
pub fn compute_health(
    sys: &SystemInfo,
    res: &ResourceSnapshot,
    processes: &[ProcessInfo],
    history: &[MetricPoint],
    alerts: &[AlertItem],
) -> HealthScore {
    let mut perf = 100f32;
    let mut privacy = 100f32;
    let mut deductions = Vec::new();
    let mut cards = Vec::new();

    let mem_pct = if res.memory.total_bytes > 0 {
        res.memory.used_bytes as f32 / res.memory.total_bytes as f32 * 100.0
    } else {
        0.0
    };
    let disk_free_pct = if res.disk.total_bytes > 0 {
        (res.disk.total_bytes.saturating_sub(res.disk.used_bytes)) as f32 / res.disk.total_bytes as f32 * 100.0
    } else {
        100.0
    };

    // 1. CPU 负载
    let recent_cpu = history.iter().rev().take(10).map(|p| p.cpu_pct).fold(0f32, |a, b| a.max(b));
    let cpu_peak = res.cpu.total_pct.max(recent_cpu);
    if cpu_peak >= 90.0 {
        perf -= 25.0;
        deductions.push(deduction("cpu_high", "[性能] CPU 持续高负载", 25.0, 25.0, RiskLevel::Danger,
            format!("当前 CPU {:.1}%，近 10 个采样点峰值 {:.1}%", res.cpu.total_pct, cpu_peak),
            "在进程排行中定位高 CPU 进程，确认是否为正常计算任务或异常常驻程序"));
        cards.push(card("cpu_high", RiskLevel::Danger, "CPU 高负载预警",
            format!("CPU 占用 {:.1}%", cpu_peak), "查看进程排行并确认负载来源", Some(format!("{:.1}%", cpu_peak))));
    } else if cpu_peak >= 75.0 {
        perf -= 12.0;
        deductions.push(deduction("cpu_elevated", "[性能] CPU 负载偏高", 12.0, 25.0, RiskLevel::Warning,
            format!("CPU 峰值 {:.1}%", cpu_peak), "若非预期，请检查进程排行中的高占用项"));
        cards.push(card("cpu_elevated", RiskLevel::Warning, "CPU 负载偏高",
            format!("CPU 占用 {:.1}%", cpu_peak), "持续偏高时可排查进程排行", Some(format!("{:.1}%", cpu_peak))));
    }

    // 2. 内存占用
    if mem_pct >= 90.0 {
        perf -= 20.0;
        deductions.push(deduction("mem_high", "[性能] 内存接近耗尽", 20.0, 20.0, RiskLevel::Danger,
            format!("已用内存 {:.1}%", mem_pct), "关闭不必要的常驻程序，检查是否存在内存增长异常"));
        cards.push(card("mem_high", RiskLevel::Danger, "内存不足预警",
            format!("内存占用 {:.1}%", mem_pct), "排查高内存进程，避免系统卡顿", Some(format!("{:.1}%", mem_pct))));
    } else if mem_pct >= 80.0 {
        perf -= 10.0;
        deductions.push(deduction("mem_elevated", "[性能] 内存占用偏高", 10.0, 20.0, RiskLevel::Warning,
            format!("已用内存 {:.1}%", mem_pct), "关注内存排行，确认是否有进程持续增长"));
    }

    // 3. 磁盘剩余空间
    if disk_free_pct < 5.0 {
        perf -= 25.0;
        deductions.push(deduction("disk_low", "[性能] 磁盘空间严重不足", 25.0, 25.0, RiskLevel::Danger,
            format!("剩余空间 {:.1}%", disk_free_pct), "使用数据维护模块扫描可清理的临时文件与缓存（清理前需预览确认）"));
        cards.push(card("disk_low", RiskLevel::Danger, "磁盘空间不足",
            format!("可用空间仅 {:.1}%", disk_free_pct), "前往数据维护预览可清理项", Some(format!("{:.1}%", disk_free_pct))));
    } else if disk_free_pct < 10.0 {
        perf -= 15.0;
        deductions.push(deduction("disk_low", "[性能] 磁盘空间偏低", 15.0, 25.0, RiskLevel::Warning,
            format!("剩余空间 {:.1}%", disk_free_pct), "建议清理临时文件与旧日志"));
        cards.push(card("disk_low", RiskLevel::Warning, "磁盘空间偏低",
            format!("可用空间 {:.1}%", disk_free_pct), "可在数据维护中预览清理项", Some(format!("{:.1}%", disk_free_pct))));
    }

    // 4. 持续高上传（阶段 1 仅基于本机网卡速率，不含进程归因）
    let high_tx_points = history.iter().rev().take(10).filter(|p| p.net_tx_bps > 1_048_576).count();
    if high_tx_points >= 5 {
        privacy -= 8.0;
        deductions.push(deduction("upload_high", "[隐私] 持续高上行流量", 8.0, 20.0, RiskLevel::Warning,
            format!("近 10 次采样中有 {} 次上行超过 1 MB/s", high_tx_points),
            "阶段 2 可在数据去向中定位具体外联进程与远端归属"));
        cards.push(card("upload_high", RiskLevel::Warning, "持续高上行流量",
            "上行速率持续超过 1 MB/s", "确认是否为备份/同步任务，阶段 2 将提供进程级外联归因", None));
    }

    // 5. 防火墙
    let fw_reason = sys.firewall_enabled.reason.as_deref().unwrap_or("");
    if sys.firewall_enabled.status != CapabilityStatus::Full {
        privacy -= 10.0;
        deductions.push(deduction("firewall_unknown", "[隐私] 防火墙状态未确认", 10.0, 25.0, RiskLevel::Warning,
            fw_reason.to_string(), "以管理员身份重启本软件以读取防火墙配置"));
        cards.push(card("firewall_unknown", RiskLevel::Warning, "防火墙状态未确认",
            fw_reason, "按需以管理员身份重启以补全检测", None));
    } else if fw_reason.contains("已关闭") {
        privacy -= 25.0;
        deductions.push(deduction("firewall_off", "[隐私] 防火墙存在关闭的配置文件", 25.0, 25.0, RiskLevel::Danger,
            fw_reason.to_string(), "在 Windows 安全中心重新启用所有防火墙配置文件"));
        cards.push(card("firewall_off", RiskLevel::Danger, "防火墙未完全启用",
            fw_reason, "在 Windows 安全中心启用被关闭的配置文件", None));
    }

    // 6. Defender
    let df_reason = sys.defender_enabled.reason.as_deref().unwrap_or("");
    if sys.defender_enabled.status != CapabilityStatus::Full {
        privacy -= 8.0;
        deductions.push(deduction("defender_unknown", "[隐私] Defender 状态未确认", 8.0, 25.0, RiskLevel::Warning,
            df_reason.to_string(), "以管理员身份重启本软件以读取安全中心服务状态"));
    } else if df_reason.contains("已停止") {
        privacy -= 25.0;
        deductions.push(deduction("defender_off", "[隐私] Windows Defender 服务已停止", 25.0, 25.0, RiskLevel::Danger,
            df_reason.to_string(), "检查是否被第三方安全软件接管或被恶意禁用"));
        cards.push(card("defender_off", RiskLevel::Danger, "系统防护服务已停止",
            df_reason, "核实防护软件状态并恢复实时保护", None));
    }

    // 7. 管理员运行提示
    if sys.is_admin {
        privacy -= 12.0;
        deductions.push(deduction("admin_mode", "[隐私] 以管理员权限运行", 12.0, 12.0, RiskLevel::Warning,
            format!("当前登录用户 {} 处于提权状态", sys.username),
            "日常监测建议以普通权限运行，仅在需要时按需提权"));
        cards.push(card("admin_mode", RiskLevel::Warning, "当前为管理员会话",
            "提权态下进程可访问更多系统资源", "日常使用建议切换回普通权限", None));
    }

    // 8. 高占用进程未签名
    let unsigned: Vec<&ProcessInfo> = processes.iter().take(8).filter(|p| p.signed == Some(false)).collect();
    if !unsigned.is_empty() {
        privacy -= 10.0;
        let names: Vec<String> = unsigned.iter().take(3).map(|p| format!("{} (PID {})", p.name, p.pid)).collect();
        deductions.push(deduction("unsigned_proc", "[隐私] 高占用进程无有效数字签名", 10.0, 20.0, RiskLevel::Warning,
            names.join("、"), "在资源监控中查看其文件路径，确认来源是否可信；进程详情可进一步校验签名"));
        cards.push(card("unsigned_proc", RiskLevel::Warning, "发现无签名高占用进程",
            names.join("、"), "核实进程路径与发布者，必要时在进程详情中校验签名", None));
    }

    // 9. 阶段 2 告警联动（按规则去重后的近期告警计入隐私扣分）
    let mut seen_rules = std::collections::HashSet::new();
    for alert in alerts.iter().take(30) {
        if !seen_rules.insert(alert.rule_id.clone()) {
            continue;
        }
        let weight = match (&alert.level, alert.confidence) {
            (RiskLevel::Danger, crate::types::Confidence::High) => 18.0,
            (RiskLevel::Danger, _) => 14.0,
            (RiskLevel::Warning, crate::types::Confidence::High) => 12.0,
            (RiskLevel::Warning, _) => 8.0,
            _ => 3.0,
        };
        privacy -= weight;
        deductions.push(deduction(
            format!("alert_{}", alert.rule_id),
            format!("[隐私] {}", alert.title),
            weight,
            18.0,
            alert.level,
            format!("{}（置信度 {}）", alert.evidence, confidence_zh(alert.confidence)),
            alert.advice.clone(),
        ));
        cards.push(card(
            format!("alert_card_{}", alert.rule_id),
            alert.level,
            alert.title.clone(),
            format!("{}（置信度 {}）", alert.evidence, confidence_zh(alert.confidence)),
            alert.advice.clone(),
            None,
        ));
    }

    perf = perf.clamp(0.0, 100.0);
    privacy = privacy.clamp(0.0, 100.0);
    let total = ((perf + privacy) / 2.0).round();

    if cards.is_empty() {
        cards.push(card("all_clear", RiskLevel::Normal, "未发现明显异常",
            "当前监测项均在正常范围", "保持当前状态，定期查看监测记录", None));
    }

    HealthScore { total, performance: perf.round(), privacy: privacy.round(), deductions, anomaly_cards: cards }
}

fn confidence_zh(c: crate::types::Confidence) -> &'static str {
    match c {
        crate::types::Confidence::High => "高",
        crate::types::Confidence::Medium => "中",
        crate::types::Confidence::Low => "低",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CapabilityInfo, CpuInfo, DiskInfo, MemoryInfo, NetworkInfo};

    fn sample_sys() -> SystemInfo {
        SystemInfo {
            os_name: "Windows 11 专业版".into(),
            os_version: "23H2".into(),
            os_build: "22631.4460".into(),
            arch: "x86_64".into(),
            hostname: "TEST-PC".into(),
            username: "tester".into(),
            uptime_secs: 1000,
            boot_time: "2026-01-01T00:00:00Z".into(),
            is_admin: false,
            firewall_enabled: CapabilityInfo { status: CapabilityStatus::Full, reason: Some("全部配置文件已启用".into()) },
            defender_enabled: CapabilityInfo { status: CapabilityStatus::Full, reason: Some("运行中".into()) },
            collected_at: "2026-01-01T01:00:00Z".into(),
        }
    }

    fn sample_res(cpu: f32, mem_used: u64, disk_used: u64) -> ResourceSnapshot {
        ResourceSnapshot {
            collected_at: "2026-01-01T01:00:00Z".into(),
            cpu: CpuInfo { total_pct: cpu, core_pcts: vec![cpu], freq_mhz: None, temperature_c: CapabilityInfo::unsupported("test") },
            memory: MemoryInfo { total_bytes: 1000, used_bytes: mem_used, available_bytes: 1000 - mem_used, swap_total_bytes: 0, swap_used_bytes: 0 },
            disk: DiskInfo { total_bytes: 1000, used_bytes: disk_used, read_bytes_per_sec: 0, write_bytes_per_sec: 0 },
            network: NetworkInfo { rx_bytes_per_sec: 0, tx_bytes_per_sec: 0, total_rx_bytes: 0, total_tx_bytes: 0 },
            gpu: CapabilityInfo::unsupported("test"),
        }
    }

    #[test]
    fn healthy_system_gets_full_score() {
        let h = compute_health(&sample_sys(), &sample_res(10.0, 300, 500), &[], &[], &[]);
        assert_eq!(h.total, 100.0);
        assert!(h.deductions.is_empty());
        assert_eq!(h.anomaly_cards.len(), 1);
        assert_eq!(h.anomaly_cards[0].level, RiskLevel::Normal);
    }

    #[test]
    fn high_load_and_disabled_firewall_deduct_with_evidence() {
        let mut sys = sample_sys();
        sys.firewall_enabled = CapabilityInfo { status: CapabilityStatus::Full, reason: Some("已关闭: Domain".into()) };
        sys.is_admin = true;
        let h = compute_health(&sys, &sample_res(95.0, 950, 980), &[], &[], &[]);
        assert!(h.total < 60.0);
        assert!(h.deductions.iter().any(|d| d.id == "cpu_high" && !d.evidence.is_empty() && !d.advice.is_empty()));
        assert!(h.deductions.iter().any(|d| d.id == "firewall_off"));
        assert!(h.deductions.iter().any(|d| d.id == "disk_low"));
        assert!(h.anomaly_cards.iter().any(|c| c.level == RiskLevel::Danger));
    }

    #[test]
    fn limited_capabilities_are_explained_not_faked() {
        let mut sys = sample_sys();
        sys.firewall_enabled = CapabilityInfo::limited("需要管理员权限");
        let h = compute_health(&sys, &sample_res(10.0, 300, 500), &[], &[], &[]);
        assert!(h.deductions.iter().any(|d| d.id == "firewall_unknown" && d.evidence.contains("管理员")));
    }
}
