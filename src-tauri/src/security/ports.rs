use std::time::Duration;

use rusqlite::Connection;
use serde::Deserialize;

use crate::{
    collector::network::ProcessMeta,
    types::{CapabilityInfo, CapabilityStatus, Confidence, ConnectionItem, OpenPort, RiskLevel, SharedFolder, WhitelistItem},
};

const SENSITIVE_PORTS: &[u16] = &[22, 23, 445, 1433, 1521, 3306, 3389, 5432, 5985, 5986, 5900, 8080];

fn is_wildcard(addr: &str) -> bool {
    addr == "0.0.0.0" || addr == "::" || addr.eq_ignore_ascii_case("::0")
}

fn is_loopback(addr: &str) -> bool {
    addr == "127.0.0.1" || addr == "::1"
}

pub fn collect_open_ports(
    process_meta: &std::collections::HashMap<u32, ProcessMeta>,
    connections: &[ConnectionItem],
    whitelist: &[WhitelistItem],
    _geoip: &crate::collector::network::GeoIpDb,
    conn: &Connection,
) -> crate::error::AppResult<Vec<OpenPort>> {
    let mut out = Vec::new();
    let mut alerts_written = 0usize;
    for c in connections {
        if c.state != "LISTEN" && !c.protocol.starts_with("UDP") {
            continue;
        }
        let wildcard = is_wildcard(&c.local_addr);
        let loopback = is_loopback(&c.local_addr);
        let exposure = if wildcard {
            "对外监听（全部网卡）"
        } else if loopback {
            "仅本机"
        } else {
            "绑定特定网卡"
        };
        let port_whitelisted = whitelist.iter().any(|w| w.kind == "port" && w.value.parse::<u16>().ok() == Some(c.local_port));
        let sensitive = SENSITIVE_PORTS.contains(&c.local_port);
        let name = process_meta.get(&c.pid).map(|m| m.name.clone()).unwrap_or_else(|| c.process_name.clone());
        let _signed = process_meta.get(&c.pid).and_then(|m| m.signed);

        let (risk, confidence, evidence, advice): (RiskLevel, Confidence, String, String) = if port_whitelisted {
            (RiskLevel::Normal, Confidence::High, "端口已在本地白名单中".into(), "无需处理".into())
        } else if wildcard && sensitive {
            (RiskLevel::Warning, Confidence::Medium,
                format!("{} 在 {}:{} 监听，且端口属于常见远程/数据库/文件共享敏感端口", name, c.local_addr, c.local_port),
                "确认是否为必要服务；建议改绑 127.0.0.1 或配置防火墙入站白名单".into())
        } else if wildcard {
            (RiskLevel::Normal, Confidence::Low,
                format!("{} 在 {}:{} 监听（全部网卡）", name, c.local_addr, c.local_port),
                "如无需局域网访问可改绑回环地址".into())
        } else {
            (RiskLevel::Normal, Confidence::High,
                format!("{} 在 {}:{} 监听（{}）", name, c.local_addr, c.local_port, exposure),
                "无需处理".into())
        };

        if risk == RiskLevel::Warning && !port_whitelisted {
            if crate::db::insert_alert_if_cooled(
                conn,
                &format!("privacy_exposed_port_{}", c.local_port),
                risk,
                confidence,
                format!("敏感端口对外监听：{}", c.local_port),
                &evidence,
                &advice,
                "privacy",
                1800,
            )? {
                alerts_written += 1;
            }
        }
        let _ = alerts_written;

        out.push(OpenPort {
            pid: c.pid,
            process_name: name,
            protocol: c.protocol.clone(),
            local_addr: c.local_addr.clone(),
            local_port: c.local_port,
            exposure: exposure.into(),
            state: c.state.clone(),
            risk,
            confidence,
            evidence,
            advice,
        });
    }
    out.sort_by(|a, b| b.risk_order().cmp(&a.risk_order()).then(a.local_port.cmp(&b.local_port)));
    Ok(out)
}

impl OpenPort {
    fn risk_order(&self) -> u8 {
        match self.risk {
            RiskLevel::Danger => 3,
            RiskLevel::Warning => 2,
            RiskLevel::Normal => 1,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SmbShare {
    name: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    description: Option<String>,
}

#[cfg(windows)]
pub fn smb_shares() -> (Vec<SharedFolder>, CapabilityInfo) {
    const SCRIPT: &str = "$x=Get-SmbShare -ErrorAction Stop | Select-Object Name,Path,Description | ConvertTo-Json -Compress; if (-not $x) { Write-Output '[]' } else { Write-Output $x }";
    match crate::platform::windows::run_readonly_ps(SCRIPT, Duration::from_secs(8)) {
        Some(output) => {
            if let Ok(list) = serde_json::from_str::<Vec<SmbShare>>(&output) {
                let shares = list.into_iter().map(|s| SharedFolder {
                    name: s.name,
                    path: s.path,
                    description: s.description,
                }).collect();
                (shares, CapabilityInfo { status: CapabilityStatus::Full, reason: None })
            } else if let Ok(one) = serde_json::from_str::<SmbShare>(&output) {
                (vec![SharedFolder { name: one.name, path: one.path, description: one.description }],
                    CapabilityInfo { status: CapabilityStatus::Full, reason: None })
            } else {
                (vec![], CapabilityInfo::limited("无法解析 SMB 共享列表"))
            }
        }
        None => (vec![], CapabilityInfo::limited("需要管理员权限或当前系统不支持读取 SMB 共享目录")),
    }
}

#[cfg(not(windows))]
pub fn smb_shares() -> (Vec<SharedFolder>, CapabilityInfo) {
    (vec![], CapabilityInfo::unsupported("当前系统不支持读取 Windows SMB 共享"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_exposure_correctly() {
        assert!(is_wildcard("0.0.0.0"));
        assert!(is_wildcard("::"));
        assert!(is_loopback("127.0.0.1"));
        assert!(is_loopback("::1"));
        assert!(!is_wildcard("192.168.1.10"));
        assert!(SENSITIVE_PORTS.contains(&3389));
    }
}
