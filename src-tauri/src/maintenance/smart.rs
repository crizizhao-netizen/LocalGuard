use std::{process::{Command, Stdio}, time::{Duration, Instant}};

use chrono::Utc;
use serde::Deserialize;

use crate::types::{CapabilityInfo, CapabilityStatus, SmartDisk, SmartStatus};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawDisk {
    friendly_name: Option<String>,
    health_status: Option<String>,
    media_type: Option<String>,
    size: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawThermal {
    instance_name: Option<String>,
    current_temperature: Option<f64>,
}

fn run_ps(script: &str, timeout: Duration) -> Option<String> {
    let wrapped = format!("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {script}");
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &wrapped])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        use std::io::Read;
        stdout.read_to_end(&mut bytes).ok()?;
        Some(bytes)
    });
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().ok().flatten() {
            if !status.success() {
                let _ = child.wait();
                return None;
            }
            let bytes = reader.join().ok()??;
            return Some(String::from_utf8_lossy(&bytes).to_string());
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn parse_list<T: for<'de> Deserialize<'de>>(text: &str) -> Vec<T> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return vec![];
    }
    if let Ok(list) = serde_json::from_str::<Vec<T>>(trimmed) {
        return list;
    }
    serde_json::from_str::<T>(trimmed).map(|one| vec![one]).unwrap_or_default()
}

#[cfg(windows)]
pub fn probe() -> SmartStatus {
    const DISK_SCRIPT: &str = "$x=Get-PhysicalDisk -ErrorAction Stop | Select-Object FriendlyName,HealthStatus,MediaType,Size | ConvertTo-Json -Compress; if (-not $x) { Write-Output '[]' } else { Write-Output $x }";
    const TEMP_SCRIPT: &str = "$x=Get-CimInstance -Namespace root/WMI -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue | Select-Object -First 8 InstanceName,CurrentTemperature | ConvertTo-Json -Compress; if (-not $x) { Write-Output '[]' } else { Write-Output $x }";

    let Some(output) = run_ps(DISK_SCRIPT, Duration::from_secs(8)) else {
        return SmartStatus {
            collected_at: Utc::now().to_rfc3339(),
            capability: CapabilityInfo::limited("无法读取 S.M.A.R.T 健康状态：需要管理员权限或当前硬件/系统不支持 Get-PhysicalDisk"),
            disks: vec![],
        };
    };
    let raw_disks: Vec<RawDisk> = parse_list(&output);
    if raw_disks.is_empty() {
        return SmartStatus {
            collected_at: Utc::now().to_rfc3339(),
            capability: CapabilityInfo::limited("Get-PhysicalDisk 返回为空，需要管理员权限或当前系统不支持"),
            disks: vec![],
        };
    }
    let temps: Vec<RawThermal> = run_ps(TEMP_SCRIPT, Duration::from_secs(6))
        .map(|s| parse_list(&s))
        .unwrap_or_default();
    let mut disks: Vec<SmartDisk> = raw_disks
        .into_iter()
        .map(|d| SmartDisk {
            name: d.friendly_name.unwrap_or_else(|| "未知磁盘".into()),
            health: d.health_status.unwrap_or_else(|| "未知".into()),
            media_type: d.media_type,
            size_bytes: d.size,
            temperature_c: None,
            details: vec!["来源: Get-PhysicalDisk（只读）".into()],
        })
        .collect();
    if temps.is_empty() {
        for d in disks.iter_mut() {
            d.details.push("温度: 未能读取（当前硬件或权限不支持 MSAcpi_ThermalZoneTemperature）".into());
        }
    }
    for t in temps.iter().filter(|t| t.instance_name.is_some() && t.current_temperature.is_some()) {
        let Some(raw_temp) = t.current_temperature else { continue };
        let c = (raw_temp / 10.0) - 273.15;
        if !(-40.0..=150.0).contains(&c) {
            continue;
        }
        let inst = t.instance_name.as_deref().unwrap_or("");
        if let Some(disk) = disks.iter_mut().find(|d| inst.to_lowercase().contains(&d.name.to_lowercase())) {
            disk.temperature_c = Some(((c * 10.0).round() / 10.0) as f32);
        }
    }
    let temp_note = if disks.iter().any(|d| d.temperature_c.is_some()) {
        "温度来自 MSAcpi_ThermalZoneTemperature（部分硬件无法提供）"
    } else {
        "未能读取磁盘温度：当前硬件或权限不支持 MSAcpi_ThermalZoneTemperature"
    };
    let cap = CapabilityInfo {
        status: CapabilityStatus::Full,
        reason: Some(temp_note.into()),
    };
    SmartStatus { collected_at: Utc::now().to_rfc3339(), capability: cap, disks }
}

#[cfg(not(windows))]
pub fn probe() -> SmartStatus {
    SmartStatus {
        collected_at: Utc::now().to_rfc3339(),
        capability: CapabilityInfo::unsupported("当前系统不支持 Windows S.M.A.R.T 探测"),
        disks: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_or_multiple_disks() {
        let one = r#"{"FriendlyName":"Disk 0","HealthStatus":"Healthy","MediaType":"SSD","Size":512000}"#;
        let list: Vec<RawDisk> = parse_list(one);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].health_status.as_deref(), Some("Healthy"));
        let many = r#"[{"FriendlyName":"A","HealthStatus":"Healthy"},{"FriendlyName":"B","HealthStatus":"Warning"}]"#;
        let list2: Vec<RawDisk> = parse_list(many);
        assert_eq!(list2.len(), 2);
    }

    #[test]
    fn smart_status_explains_limited_capability() {
        let s = probe();
        if s.capability.status != CapabilityStatus::Full {
            assert!(s.capability.reason.is_some());
            assert!(s.disks.is_empty(), "受限时不得伪造磁盘健康数据");
        }
    }
}
