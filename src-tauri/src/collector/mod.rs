pub mod network;

use std::{collections::HashMap, time::Instant};

use chrono::Utc;
use parking_lot::Mutex;
use sysinfo::{CpuRefreshKind, Disks, MemoryRefreshKind, Networks, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System, UpdateKind};

use crate::types::{CapabilityInfo, CpuInfo, DiskInfo, MemoryInfo, NetworkInfo, ProcessInfo, ResourceSnapshot};

fn network_totals(networks: &Networks) -> (u64, u64) {
    networks.list().values().fold((0u64, 0u64), |(rx, tx), data| {
        (rx.saturating_add(data.total_received()), tx.saturating_add(data.total_transmitted()))
    })
}

fn disk_totals(disks: &Disks) -> (u64, u64, u64, u64) {
    let mut total = 0u64;
    let mut used = 0u64;
    let mut read_total = 0u64;
    let mut write_total = 0u64;
    for disk in disks.list() {
        let space = disk.total_space();
        if space > 0 {
            total = total.saturating_add(space);
            used = used.saturating_add(space.saturating_sub(disk.available_space()));
        }
        let usage = disk.usage();
        read_total = read_total.saturating_add(usage.total_read_bytes);
        write_total = write_total.saturating_add(usage.total_written_bytes);
    }
    (total, used, read_total, write_total)
}

struct Inner {
    sys: System,
    disks: Disks,
    networks: Networks,
    last_ts: Instant,
    last_disk_read: u64,
    last_disk_write: u64,
    last_net_rx: u64,
    last_net_tx: u64,
    prev_proc_disk: HashMap<u32, (u64, u64)>,
    proc_ts: Instant,
}

pub struct Collector {
    inner: Mutex<Inner>,
}

impl Collector {
    pub fn new() -> Self {
        let mut sys = System::new_with_specifics(
            RefreshKind::nothing()
                .with_cpu(CpuRefreshKind::everything())
                .with_memory(MemoryRefreshKind::everything()),
        );
        sys.refresh_cpu_all();
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        sys.refresh_cpu_all();
        sys.refresh_memory();

        let mut disks = Disks::new_with_refreshed_list();
        let mut networks = Networks::new_with_refreshed_list();
        disks.refresh(false);
        networks.refresh(false);
        let (_, _, last_disk_read, last_disk_write) = disk_totals(&disks);
        let (last_net_rx, last_net_tx) = network_totals(&networks);

        let now = Instant::now();
        Self {
            inner: Mutex::new(Inner {
                sys,
                disks,
                networks,
                last_ts: now,
                last_disk_read,
                last_disk_write,
                last_net_rx,
                last_net_tx,
                prev_proc_disk: HashMap::new(),
                proc_ts: now,
            }),
        }
    }

    pub fn sample_resources(&self) -> ResourceSnapshot {
        let mut inner = self.inner.lock();
        let now = Instant::now();
        inner.sys.refresh_cpu_all();
        inner.sys.refresh_memory();
        inner.disks.refresh(false);
        inner.networks.refresh(false);
        let elapsed = now.duration_since(inner.last_ts).as_secs_f64().max(0.05);
        inner.last_ts = now;

        let (disk_total, disk_used, total_read, total_write) = disk_totals(&inner.disks);
        let read_bps = ((total_read.saturating_sub(inner.last_disk_read)) as f64 / elapsed) as u64;
        let write_bps = ((total_write.saturating_sub(inner.last_disk_write)) as f64 / elapsed) as u64;
        inner.last_disk_read = total_read;
        inner.last_disk_write = total_write;

        let (total_rx, total_tx) = network_totals(&inner.networks);
        let rx_bps = ((total_rx.saturating_sub(inner.last_net_rx)) as f64 / elapsed) as u64;
        let tx_bps = ((total_tx.saturating_sub(inner.last_net_tx)) as f64 / elapsed) as u64;
        inner.last_net_rx = total_rx;
        inner.last_net_tx = total_tx;

        ResourceSnapshot {
            collected_at: Utc::now().to_rfc3339(),
            cpu: CpuInfo {
                total_pct: inner.sys.global_cpu_usage(),
                core_pcts: inner.sys.cpus().iter().map(|c| c.cpu_usage()).collect(),
                freq_mhz: inner.sys.cpus().first().map(|c| c.frequency() as u32).filter(|v| *v > 0),
                temperature_c: CapabilityInfo::unsupported("当前系统/权限不支持读取 CPU 温度（需硬件传感器接口）"),
            },
            memory: MemoryInfo {
                total_bytes: inner.sys.total_memory(),
                used_bytes: inner.sys.used_memory(),
                available_bytes: inner.sys.available_memory(),
                swap_total_bytes: inner.sys.total_swap(),
                swap_used_bytes: inner.sys.used_swap(),
            },
            disk: DiskInfo {
                total_bytes: disk_total,
                used_bytes: disk_used,
                read_bytes_per_sec: read_bps,
                write_bytes_per_sec: write_bps,
            },
            network: NetworkInfo {
                rx_bytes_per_sec: rx_bps,
                tx_bytes_per_sec: tx_bps,
                total_rx_bytes: total_rx,
                total_tx_bytes: total_tx,
            },
            gpu: CapabilityInfo::unsupported("阶段 1 未启用 GPU 利用率读取（需驱动性能计数器/管理员权限）"),
        }
    }

    pub fn sample_processes(&self) -> Vec<ProcessInfo> {
        let mut inner = self.inner.lock();
        let refresh = ProcessRefreshKind::nothing()
            .with_cpu()
            .with_memory()
            .with_disk_usage()
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_exe(UpdateKind::OnlyIfNotSet);
        inner.sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
        let now = Instant::now();
        let elapsed = now.duration_since(inner.proc_ts).as_secs_f64().max(0.05);
        inner.proc_ts = now;

        let mut result: Vec<ProcessInfo> = Vec::with_capacity(inner.sys.processes().len());
        let mut current_disk: HashMap<u32, (u64, u64)> = HashMap::new();
        for (pid, proc) in inner.sys.processes() {
            let pid = pid.as_u32();
            if pid == 0 {
                continue;
            }
            let usage = proc.disk_usage();
            let (read_total, write_total) = (usage.total_read_bytes, usage.total_written_bytes);
            current_disk.insert(pid, (read_total, write_total));
            let (prev_read, prev_write) = inner.prev_proc_disk.get(&pid).copied().unwrap_or((read_total, write_total));
            let read_bps = ((read_total.saturating_sub(prev_read)) as f64 / elapsed) as u64;
            let write_bps = ((write_total.saturating_sub(prev_write)) as f64 / elapsed) as u64;

            let path = proc.exe().and_then(|p| p.to_str()).map(|s| s.to_string());
            let cmdline = {
                let c = proc.cmd();
                if c.is_empty() { None } else { Some(c.iter().map(|s| s.to_string_lossy()).collect::<Vec<_>>().join(" ")) }
            };
            result.push(ProcessInfo {
                pid,
                parent_pid: proc.parent().map(|p| p.as_u32()),
                name: proc.name().to_string_lossy().to_string(),
                path,
                cmdline,
                cpu_pct: proc.cpu_usage(),
                mem_bytes: proc.memory(),
                disk_read_bytes_per_sec: read_bps,
                disk_write_bytes_per_sec: write_bps,
                run_time_secs: proc.run_time(),
                signed: None,
                signer: None,
                status: format!("{:?}", proc.status()),
            });
        }
        inner.prev_proc_disk = current_disk;
        result.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct).then(b.mem_bytes.cmp(&a.mem_bytes)));
        result
    }
}
