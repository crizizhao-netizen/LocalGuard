use std::{collections::{HashMap, HashSet}, net::{IpAddr, Ipv4Addr, Ipv6Addr}};

use chrono::Utc;
use serde::Deserialize;

use crate::{
    db,
    error::AppResult,
    types::{
        AddrKind, CapabilityInfo, CapabilityStatus, Confidence, ConnectionItem, GeoIpStatus,
        NetworkProcessSummary, NetworkSnapshot, RiskLevel, WhitelistItem,
    },
};

const COMMON_PORTS: &[u16] = &[
    20, 21, 22, 25, 53, 67, 68, 80, 110, 123, 143, 443, 445, 465, 500, 587, 993, 995, 1194,
    1433, 1521, 1900, 2049, 3306, 3389, 4500, 5432, 5353, 5985, 5986, 8080, 8443, 51820,
];
const CHURN_WINDOW_SECS: i64 = 60;
const CHURN_THRESHOLD: usize = 15;
const LONG_CONN_SECS: u64 = 300;
const ALERT_COOLDOWN_SECS: i64 = 600;

/// 纯离线 IP 分类：回环 / RFC1918 私网 / 链路本地 / CGNAT / 组播 / 未指定 / 公网。
pub fn classify_ip(ip: IpAddr) -> AddrKind {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            if o[0] == 127 {
                AddrKind::Loopback
            } else if o == [0, 0, 0, 0] {
                AddrKind::Unspecified
            } else if o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168) {
                AddrKind::Private
            } else if o[0] == 169 && o[1] == 254 {
                AddrKind::LinkLocal
            } else if o[0] == 100 && (64..=127).contains(&o[1]) {
                AddrKind::CarrierGradeNat
            } else if (224..=239).contains(&o[0]) {
                AddrKind::Multicast
            } else {
                AddrKind::Public
            }
        }
        IpAddr::V6(v) => {
            if v.is_loopback() {
                AddrKind::Loopback
            } else if v.is_unspecified() {
                AddrKind::Unspecified
            } else if v.is_multicast() {
                AddrKind::Multicast
            } else {
                let s = v.segments();
                if (s[0] & 0xffc0) == 0xfc00 {
                    AddrKind::Private
                } else if (s[0] & 0xffc0) == 0xfe80 {
                    AddrKind::LinkLocal
                } else if (s[0] & 0xff00) == 0xfd00 {
                    AddrKind::Private
                } else {
                    // IPv4-mapped IPv6 (::ffff:a.b.c.d) 复用 IPv4 分类
                    if let Some(mapped) = v.to_ipv4_mapped() {
                        return classify_ip(IpAddr::V4(mapped));
                    }
                    AddrKind::Public
                }
            }
        }
    }
}

pub fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let Some((network, prefix)) = cidr.split_once('/') else {
        return cidr.parse::<IpAddr>().ok() == Some(ip);
    };
    let Ok(prefix) = prefix.parse::<u32>() else { return false };
    match (network.parse::<IpAddr>(), ip) {
        (Ok(IpAddr::V4(net)), IpAddr::V4(addr)) => {
            if prefix > 32 { return false; }
            if prefix == 0 { return true; }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(net) & mask) == (u32::from(addr) & mask)
        }
        (Ok(IpAddr::V6(net)), IpAddr::V6(addr)) => {
            if prefix > 128 { return false; }
            if prefix == 0 { return true; }
            let full = prefix / 16;
            let rest = prefix % 16;
            let net_s = net.segments();
            let addr_s = addr.segments();
            for i in 0..full as usize {
                if net_s[i] != addr_s[i] { return false; }
            }
            if rest == 0 { return true; }
            let mask = u16::MAX << (16 - rest);
            (net_s[full as usize] & mask) == (addr_s[full as usize] & mask)
        }
        _ => false,
    }
}

#[derive(Debug, Default, Deserialize)]
struct CustomGeoMap {
    #[serde(default)]
    entries: HashMap<String, String>,
}

pub struct GeoIpDb {
    #[allow(dead_code)]
    mmdb: Option<maxminddb::Reader<Vec<u8>>>,
    custom: HashMap<String, String>,
    status: GeoIpStatus,
}

impl GeoIpDb {
    pub fn empty() -> Self {
        Self {
            mmdb: None,
            custom: HashMap::new(),
            status: GeoIpStatus {
                status: CapabilityStatus::Unsupported,
                reason: Some("未配置离线 GeoIP 库，仅区分内网/公网；不会联网查询".into()),
                source: None,
                database_type: "none".into(),
            },
        }
    }

    pub fn load(path: Option<&str>) -> Self {
        let Some(path) = path.map(str::trim).filter(|s| !s.is_empty()) else {
            return Self::empty();
        };
        let p = std::path::Path::new(path);
        if !p.is_absolute() || !p.is_file() {
            return Self {
                mmdb: None,
                custom: HashMap::new(),
                status: GeoIpStatus {
                    status: CapabilityStatus::Limited,
                    reason: Some(format!("离线 GeoIP 路径无效或文件不存在：{path}；仅区分内网/公网，不联网查询")),
                    source: Some(path.into()),
                    database_type: "invalid".into(),
                },
            };
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
        match ext.as_str() {
            "mmdb" => match maxminddb::Reader::open_readfile(p) {
                Ok(reader) => {
                    let db_type = reader.metadata().database_type.clone();
                    Self {
                        mmdb: Some(reader),
                        custom: HashMap::new(),
                        status: GeoIpStatus {
                            status: CapabilityStatus::Full,
                            reason: Some("已从本地离线 MaxMind DB 加载，不联网查询".into()),
                            source: Some(path.into()),
                            database_type: db_type,
                        },
                    }
                }
                Err(e) => Self {
                    mmdb: None,
                    custom: HashMap::new(),
                    status: GeoIpStatus {
                        status: CapabilityStatus::Limited,
                        reason: Some(format!("离线 GeoIP 库解析失败：{e}；仅区分内网/公网，不联网查询")),
                        source: Some(path.into()),
                        database_type: "invalid".into(),
                    },
                },
            },
            "json" => match std::fs::read_to_string(p)
                .map_err(|e| e.to_string())
                .and_then(|s| serde_json::from_str::<CustomGeoMap>(&s).map_err(|e| e.to_string()))
            {
                Ok(map) => {
                    let count = map.entries.len();
                    Self {
                        mmdb: None,
                        custom: map.entries,
                        status: GeoIpStatus {
                            status: CapabilityStatus::Full,
                            reason: Some(format!("已加载 {count} 条本地离线 IP/CIDR 归属规则，不联网查询")),
                            source: Some(path.into()),
                            database_type: "offline-json".into(),
                        },
                    }
                }
                Err(e) => Self {
                    mmdb: None,
                    custom: HashMap::new(),
                    status: GeoIpStatus {
                        status: CapabilityStatus::Limited,
                        reason: Some(format!("离线 JSON 规则解析失败：{e}；不联网查询")),
                        source: Some(path.into()),
                        database_type: "invalid".into(),
                    },
                },
            },
            _ => Self {
                mmdb: None,
                custom: HashMap::new(),
                status: GeoIpStatus {
                    status: CapabilityStatus::Limited,
                    reason: Some("仅支持本地 .mmdb 或 .json 离线归属库；不联网查询".into()),
                    source: Some(path.into()),
                    database_type: "unsupported-format".into(),
                },
            },
        }
    }

    pub fn status(&self) -> GeoIpStatus {
        self.status.clone()
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        if let Some(reader) = &self.mmdb {
            if let Ok(result) = reader.lookup(ip) {
                if result.has_data() {
                    let paths: Vec<Vec<maxminddb::PathElement<'_>>> = vec![
                        maxminddb::path!["country", "names", "zh-CN"].to_vec(),
                        maxminddb::path!["country", "names", "en"].to_vec(),
                        maxminddb::path!["country", "iso_code"].to_vec(),
                        maxminddb::path!["continent", "names", "en"].to_vec(),
                    ];
                    for path in &paths {
                        if let Ok(Some(v)) = result.decode_path::<&str>(path) {
                            return Some(v.to_string());
                        }
                    }
                }
            }
        }
        let ip_str = ip.to_string();
        if let Some(v) = self.custom.get(&ip_str) {
            return Some(v.clone());
        }
        self.custom
            .iter()
            .find(|(cidr, _)| cidr_contains(cidr, ip))
            .map(|(_, v)| v.clone())
    }
}

pub struct ProcessMeta {
    pub name: String,
    pub path: Option<String>,
    pub signed: Option<bool>,
    pub signer: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RawConn {
    pid: u32,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    protocol: &'static str,
    state: String,
}

#[cfg(windows)]
fn ntohs(v: u32) -> u16 {
    (((v & 0xff) << 8) | ((v >> 8) & 0xff)) as u16
}

#[cfg(windows)]
fn tcp_state_name(state: u32) -> String {
    use windows::Win32::NetworkManagement::IpHelper::*;
    match state {
        x if x == MIB_TCP_STATE_CLOSED.0 as u32 => "CLOSED",
        x if x == MIB_TCP_STATE_LISTEN.0 as u32 => "LISTEN",
        x if x == MIB_TCP_STATE_SYN_SENT.0 as u32 => "SYN_SENT",
        x if x == MIB_TCP_STATE_SYN_RCVD.0 as u32 => "SYN_RCVD",
        x if x == MIB_TCP_STATE_ESTAB.0 as u32 => "ESTABLISHED",
        x if x == MIB_TCP_STATE_FIN_WAIT1.0 as u32 => "FIN_WAIT1",
        x if x == MIB_TCP_STATE_FIN_WAIT2.0 as u32 => "FIN_WAIT2",
        x if x == MIB_TCP_STATE_CLOSE_WAIT.0 as u32 => "CLOSE_WAIT",
        x if x == MIB_TCP_STATE_CLOSING.0 as u32 => "CLOSING",
        x if x == MIB_TCP_STATE_LAST_ACK.0 as u32 => "LAST_ACK",
        x if x == MIB_TCP_STATE_TIME_WAIT.0 as u32 => "TIME_WAIT",
        _ => "UNKNOWN",
    }
    .to_string()
}

#[cfg(windows)]
fn read_table<T: Copy>(af: u32, is_udp: bool) -> Vec<T> {
    use windows::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID};
    let mut size = 0u32;
    let rc = unsafe {
        if is_udp {
            GetExtendedUdpTable(None, &mut size, false, af, UDP_TABLE_OWNER_PID, 0)
        } else {
            GetExtendedTcpTable(None, &mut size, false, af, TCP_TABLE_OWNER_PID_ALL, 0)
        }
    };
    // ERROR_INSUFFICIENT_BUFFER = 122
    if rc != 122 || size == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize];
    let rc = unsafe {
        if is_udp {
            GetExtendedUdpTable(Some(buf.as_mut_ptr() as *mut std::ffi::c_void), &mut size, false, af, UDP_TABLE_OWNER_PID, 0)
        } else {
            GetExtendedTcpTable(Some(buf.as_mut_ptr() as *mut std::ffi::c_void), &mut size, false, af, TCP_TABLE_OWNER_PID_ALL, 0)
        }
    };
    if rc != 0 || buf.len() < 4 {
        return Vec::new();
    }
    let Some(head) = buf.get(..4).and_then(|s| <[u8; 4]>::try_from(s).ok()) else {
        return Vec::new();
    };
    let count = u32::from_ne_bytes(head) as usize;
    let row_size = std::mem::size_of::<T>();
    if count == 0 || count.checked_mul(row_size).map(|n| n + 4 > buf.len()).unwrap_or(true) {
        return Vec::new();
    }
    let ptr = unsafe { buf.as_ptr().add(4) as *const T };
    unsafe { std::slice::from_raw_parts(ptr, count).to_vec() }
}

#[cfg(windows)]
fn enumerate_raw_tables() -> (Vec<RawConn>, Option<String>) {
    use windows::Win32::{
        NetworkManagement::IpHelper::*,
        Networking::WinSock::{AF_INET, AF_INET6},
    };
    let mut out: Vec<RawConn> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for row in read_table::<MIB_TCPROW_OWNER_PID>(AF_INET.0 as u32, false) {
        out.push(RawConn {
            pid: row.dwOwningPid,
            local_ip: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr)),
            local_port: ntohs(row.dwLocalPort),
            remote_ip: IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr)),
            remote_port: ntohs(row.dwRemotePort),
            protocol: "TCP",
            state: tcp_state_name(row.dwState),
        });
    }
    for row in read_table::<MIB_TCP6ROW_OWNER_PID>(AF_INET6.0 as u32, false) {
        out.push(RawConn {
            pid: row.dwOwningPid,
            local_ip: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
            local_port: ntohs(row.dwLocalPort),
            remote_ip: IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
            remote_port: ntohs(row.dwRemotePort),
            protocol: "TCP6",
            state: tcp_state_name(row.dwState),
        });
    }
    for row in read_table::<MIB_UDPROW_OWNER_PID>(AF_INET.0 as u32, true) {
        out.push(RawConn {
            pid: row.dwOwningPid,
            local_ip: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr)),
            local_port: ntohs(row.dwLocalPort),
            remote_ip: IpAddr::V4(Ipv4Addr::from(0)),
            remote_port: 0,
            protocol: "UDP",
            state: "BOUND".to_string(),
        });
    }
    for row in read_table::<MIB_UDP6ROW_OWNER_PID>(AF_INET6.0 as u32, true) {
        out.push(RawConn {
            pid: row.dwOwningPid,
            local_ip: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
            local_port: ntohs(row.dwLocalPort),
            remote_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            remote_port: 0,
            protocol: "UDP6",
            state: "BOUND".to_string(),
        });
    }
    if out.is_empty() {
        errors.push("GetExtendedTcpTable/GetExtendedUdpTable 返回空表（需要管理员权限或系统不支持）".to_string());
    }
    (out, if errors.is_empty() { None } else { Some(errors.join("；")) })
}

#[cfg(not(windows))]
fn enumerate_raw_tables() -> (Vec<RawConn>, Option<String>) {
    (Vec::new(), Some("当前系统不支持 Windows 扩展连接表枚举".into()))
}

pub fn is_whitelisted(whitelist: &[WhitelistItem], c: &RawConn, name: &str, path: Option<&str>) -> bool {
    whitelist.iter().any(|w| match w.kind.as_str() {
        "process" => name.eq_ignore_ascii_case(&w.value),
        "path" | "process_path" => path.is_some_and(|p| p.to_lowercase().contains(&w.value.to_lowercase())),
        "ip" => cidr_contains(&w.value, c.remote_ip) || c.remote_ip.to_string() == w.value,
        "port" => w.value.parse::<u16>().ok() == Some(c.remote_port),
        _ => false,
    })
}

pub struct NetworkCollector {
    first_seen: HashMap<String, i64>,
}

impl Default for NetworkCollector {
    fn default() -> Self {
        Self { first_seen: HashMap::new() }
    }
}

impl NetworkCollector {
    pub fn collect(
        &mut self,
        geoip: &GeoIpDb,
        whitelist: &[WhitelistItem],
        processes: &HashMap<u32, ProcessMeta>,
        conn: &rusqlite::Connection,
        persist: bool,
    ) -> AppResult<NetworkSnapshot> {
        let now = Utc::now().timestamp();
        let (raw_conns, error) = enumerate_raw_tables();
        // 清理超过 1 小时的首次观测记录，避免内存增长
        if self.first_seen.len() > 4000 {
            self.first_seen.retain(|_, v| now - *v < 3600);
        }

        let mut connections = Vec::with_capacity(raw_conns.len());
        let mut alerts_written = 0usize;
        let mut new_counts: HashMap<u32, usize> = HashMap::new();
        let mut public_connections = 0usize;
        let mut listening_count = 0usize;
        let mut unusual_port_count = 0usize;

        for r in &raw_conns {
            let key = format!(
                "{}|{}|{}:{}|{}:{}|{}",
                r.protocol, r.pid, r.local_ip, r.local_port, r.remote_ip, r.remote_port, r.state
            );
            let first = *self.first_seen.entry(key).or_insert(now);
            if first == now {
                *new_counts.entry(r.pid).or_insert(0) += 1;
            }
            let observed_duration = (now - first).max(0) as u64;
            let meta = processes.get(&r.pid);
            let name = meta.map(|m| m.name.clone()).unwrap_or_else(|| format!("PID {}", r.pid));
            let path = meta.and_then(|m| m.path.clone());
            let signed = meta.and_then(|m| m.signed);
            let signer = meta.and_then(|m| m.signer.clone());
            let addr_kind = classify_ip(r.remote_ip);
            let is_public = addr_kind == AddrKind::Public;
            let is_listen = r.state == "LISTEN" || r.protocol.starts_with("UDP");
            let unusual_port = is_public && !r.state.is_empty() && r.remote_port > 0 && !COMMON_PORTS.contains(&r.remote_port);
            let whitelisted = is_whitelisted(whitelist, r, &name, path.as_deref());

            if is_public && !is_listen { public_connections += 1; }
            if r.state == "LISTEN" { listening_count += 1; }
            if unusual_port { unusual_port_count += 1; }

            let geo_country = if is_public && r.remote_port > 0 { geoip.lookup(r.remote_ip) } else { None };

            let (risk, confidence, evidence, advice, rule_id) = if whitelisted {
                (RiskLevel::Normal, Confidence::High,
                    "匹配用户本地白名单规则".into(), "如不再信任可移出白名单".into(), None)
            } else if is_public && !is_listen && signed == Some(false) {
                (RiskLevel::Warning, Confidence::Medium,
                    format!("无有效数字签名的进程与公网 {}:{} 建立 {} 连接（{}）", r.remote_ip, r.remote_port, r.protocol, addr_kind_label(addr_kind)),
                    "核实进程路径与发布者；确认来源可信后可加入白名单".into(),
                    Some("net_unsigned_public"))
            } else if is_public && !is_listen && unusual_port && observed_duration >= LONG_CONN_SECS {
                (RiskLevel::Warning, Confidence::Low,
                    format!("非常用端口 {}:{} 的持续连接（已观测 {}，非系统建连时长）", r.remote_ip, r.remote_port, format_duration(observed_duration)),
                    "确认是否为应用自定义协议；非预期时检查进程来源".into(),
                    Some("net_unusual_long_conn"))
            } else {
                (RiskLevel::Normal, Confidence::Low,
                    format!("{} {} -> {}:{}（{}）", r.protocol, r.local_addr_label(), r.remote_ip, r.remote_port, addr_kind_label(addr_kind)),
                    "无需处理".into(), None)
            };

            if let Some(rule) = rule_id {
                let title = match rule {
                    "net_unsigned_public" => "无签名进程公网外联",
                    _ => "非常用端口持续长连接",
                };
                if db::insert_alert_if_cooled(
                    conn, rule, risk, confidence, title, &evidence, &advice, "network", ALERT_COOLDOWN_SECS,
                )? {
                    alerts_written += 1;
                }
            }

            connections.push(ConnectionItem {
                pid: r.pid,
                process_name: name,
                process_path: path,
                signed,
                signer,
                local_addr: r.local_ip.to_string(),
                local_port: r.local_port,
                remote_addr: r.remote_ip.to_string(),
                remote_port: r.remote_port,
                protocol: r.protocol.to_string(),
                state: r.state.clone(),
                addr_kind,
                geo_country,
                observed_duration_secs: Some(observed_duration),
                bytes_sent: None,
                bytes_recv: None,
                whitelisted,
                risk,
                confidence,
                evidence,
                advice,
            });
        }

        // 高频新建连接启发式（仅统计本软件运行期间新观测到的连接）
        let mut summary_map: HashMap<u32, NetworkProcessSummary> = HashMap::new();
        for c in &connections {
            let entry = summary_map.entry(c.pid).or_insert_with(|| NetworkProcessSummary {
                pid: c.pid,
                name: c.process_name.clone(),
                path: c.process_path.clone(),
                signed: c.signed,
                signer: c.signer.clone(),
                connection_count: 0,
                public_ip_count: 0,
                unusual_port_count: 0,
                high_churn: false,
                whitelisted: c.whitelisted,
                risk: RiskLevel::Normal,
                confidence: Confidence::Low,
                evidence: String::new(),
                advice: String::new(),
            });
            entry.connection_count += 1;
            if c.whitelisted { entry.whitelisted = true; }
            if c.addr_kind == AddrKind::Public && c.remote_port > 0 && c.state != "LISTEN" {
                // 用集合去重公网 IP 计数由下方处理
                entry.public_ip_count += 1;
            }
            if c.risk != RiskLevel::Normal { entry.risk = c.risk; }
        }
        // 精确去重每个进程的公网 IP 数
        let mut public_ips: HashMap<u32, HashSet<String>> = HashMap::new();
        for c in &connections {
            if c.addr_kind == AddrKind::Public && c.remote_port > 0 && c.state != "LISTEN" {
                public_ips.entry(c.pid).or_default().insert(c.remote_addr.clone());
            }
        }
        for (pid, set) in public_ips {
            if let Some(s) = summary_map.get_mut(&pid) { s.public_ip_count = set.len(); }
        }
        for c in &connections {
            if c.addr_kind == AddrKind::Public && !COMMON_PORTS.contains(&c.remote_port) && c.remote_port > 0 {
                if let Some(s) = summary_map.get_mut(&c.pid) { s.unusual_port_count += 1; }
            }
        }
        for (pid, count) in new_counts {
            if count >= CHURN_THRESHOLD {
                if let Some(s) = summary_map.get_mut(&pid) {
                    s.high_churn = true;
                    if !s.whitelisted {
                        s.risk = RiskLevel::Warning;
                        s.confidence = Confidence::Medium;
                        s.evidence = format!("近 {CHURN_WINDOW_SECS} 秒新观测到 {count} 条连接（本软件运行期统计）");
                        s.advice = "确认是否为下载器/P2P 或异常扫描行为；可信程序可加入白名单".into();
                        if db::insert_alert_if_cooled(
                            conn, "net_high_churn", RiskLevel::Warning, Confidence::Medium,
                            "高频新建网络连接", &s.evidence, &s.advice, "network", ALERT_COOLDOWN_SECS,
                        )? {
                            alerts_written += 1;
                        }
                    }
                }
            }
        }
        for s in summary_map.values_mut() {
            if s.evidence.is_empty() {
                s.evidence = format!(
                    "当前 {} 条连接，其中公网 {} 个目标 IP；签名状态：{}",
                    s.connection_count,
                    s.public_ip_count,
                    match s.signed { Some(true) => "已签名", Some(false) => "无有效签名", None => "未校验/受限" }
                );
                s.advice = "无需处理".into();
                s.confidence = if s.signed.is_some() { Confidence::Medium } else { Confidence::Low };
            }
        }

        let mut processes: Vec<NetworkProcessSummary> = summary_map.into_values().collect();
        processes.sort_by(|a, b| {
            b.risk_order().cmp(&a.risk_order())
                .then(b.public_ip_count.cmp(&a.public_ip_count))
                .then(b.connection_count.cmp(&a.connection_count))
        });

        let cap = match error {
            Some(reason) => CapabilityInfo::limited(reason),
            None => CapabilityInfo::full(),
        };
        // 落库（节流由调用方控制）
        if persist {
            db::insert_connections(conn, &connections)?;
        }

        Ok(NetworkSnapshot {
            collected_at: Utc::now().to_rfc3339(),
            total_connections: connections.len(),
            public_connections,
            listening_count,
            unusual_port_count,
            geoip: geoip.status(),
            enum_capability: cap,
            bytes_capability: CapabilityInfo::limited(
                "逐连接/逐进程精确字节统计需要管理员权限与 Windows TCP EStats 支持，当前未提供；不显示估算值",
            ),
            duration_capability: CapabilityInfo::limited(
                "Windows 扩展连接表不提供建连时间；持续时间自 LocalGuard 首次观测该连接起计算，非系统真实建连时长",
            ),
            whitelist: whitelist.to_vec(),
            connections,
            processes,
            alerts_generated: alerts_written,
        })
    }
}

impl NetworkProcessSummary {
    fn risk_order(&self) -> u8 {
        match self.risk {
            RiskLevel::Danger => 3,
            RiskLevel::Warning => 2,
            RiskLevel::Normal => 1,
        }
    }
}

impl RawConn {
    fn local_addr_label(&self) -> String {
        format!("{}:{}", self.local_ip, self.local_port)
    }
}

fn addr_kind_label(kind: AddrKind) -> &'static str {
    match kind {
        AddrKind::Loopback => "回环",
        AddrKind::Private => "局域网",
        AddrKind::LinkLocal => "链路本地",
        AddrKind::CarrierGradeNat => "运营商级私网",
        AddrKind::Public => "公网",
        AddrKind::Unspecified => "未指定",
        AddrKind::Multicast => "组播",
    }
}

fn format_duration(secs: u64) -> String {
    if secs >= 3600 { format!("{} 小时", secs / 3600) }
    else if secs >= 60 { format!("{} 分钟", secs / 60) }
    else { format!("{} 秒", secs) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_loopback_private_linklocal_and_public() {
        assert_eq!(classify_ip("127.0.0.1".parse().unwrap()), AddrKind::Loopback);
        assert_eq!(classify_ip("::1".parse().unwrap()), AddrKind::Loopback);
        assert_eq!(classify_ip("10.1.2.3".parse().unwrap()), AddrKind::Private);
        assert_eq!(classify_ip("172.16.0.1".parse().unwrap()), AddrKind::Private);
        assert_eq!(classify_ip("172.32.0.1".parse().unwrap()), AddrKind::Public);
        assert_eq!(classify_ip("192.168.1.1".parse().unwrap()), AddrKind::Private);
        assert_eq!(classify_ip("169.254.1.1".parse().unwrap()), AddrKind::LinkLocal);
        assert_eq!(classify_ip("100.64.0.1".parse().unwrap()), AddrKind::CarrierGradeNat);
        assert_eq!(classify_ip("8.8.8.8".parse().unwrap()), AddrKind::Public);
        assert_eq!(classify_ip("224.0.0.1".parse().unwrap()), AddrKind::Multicast);
        assert_eq!(classify_ip("0.0.0.0".parse().unwrap()), AddrKind::Unspecified);
        assert_eq!(classify_ip("fd00::1".parse().unwrap()), AddrKind::Private);
        assert_eq!(classify_ip("fe80::1".parse().unwrap()), AddrKind::LinkLocal);
        assert_eq!(classify_ip("::ffff:192.168.0.5".parse().unwrap()), AddrKind::Private);
    }

    #[test]
    fn offline_json_geoip_and_cidr_match_without_network() {
        let mut entries = HashMap::new();
        entries.insert("8.8.8.0/24".to_string(), "美国".to_string());
        entries.insert("1.1.1.1".to_string(), "澳大利亚".to_string());
        let db = GeoIpDb {
            mmdb: None,
            custom: entries,
            status: GeoIpStatus {
                status: CapabilityStatus::Full,
                reason: None,
                source: Some("test.json".into()),
                database_type: "offline-json".into(),
            },
        };
        assert_eq!(db.lookup("8.8.8.8".parse().unwrap()).as_deref(), Some("美国"));
        assert_eq!(db.lookup("1.1.1.1".parse().unwrap()).as_deref(), Some("澳大利亚"));
        assert_eq!(db.lookup("9.9.9.9".parse().unwrap()), None);
        assert!(cidr_contains("2001:4860::/32", "2001:4860:4860::8888".parse().unwrap()));
    }

    #[test]
    fn empty_geoip_reports_offline_only_reason() {
        let db = GeoIpDb::empty();
        assert_eq!(db.status().status, CapabilityStatus::Unsupported);
        assert!(db.status().reason.unwrap().contains("未配置离线 GeoIP 库"));
    }
}
