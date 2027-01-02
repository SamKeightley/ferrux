use ferrux_pseudofs::procfs::{
    CpuSnapshot, FixedText, KERNEL_VERSION, MAX_MAPS, MAX_MOUNTS, MapEntry, MemSnapshot,
    MountEntry, ProcFile, Procfs, SelfStatus, StatSnapshot, TaskState, UptimeSnapshot,
};
use ferrux_types::{Errno, Gid, LogicalTick, Pid, ProtFlags, Uid, VirtAddr};

fn read_all(procfs: &Procfs, file: ProcFile) -> Result<String, Errno> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut chunk = [0u8; 32];
    loop {
        let n = procfs.read_file(file, offset, &mut chunk)?;
        if n == 0 {
            break;
        }
        let slice = chunk.get(..n).ok_or(Errno::Eio)?;
        out.extend_from_slice(slice);
        offset = offset.saturating_add(n);
    }
    String::from_utf8(out).map_err(|_| Errno::Einval)
}

#[test]
fn version_contains_7_4_0_ferrux() {
    let procfs = Procfs::new();
    let text = read_all(&procfs, ProcFile::Version).unwrap_or_default();
    assert!(text.contains(KERNEL_VERSION));
    assert!(text.starts_with("Linux version 7.4.0-ferrux "));
    assert!(text.ends_with('\n'));
}

#[test]
fn cmdline_empty_and_populated() {
    let mut procfs = Procfs::new();
    assert_eq!(read_all(&procfs, ProcFile::Cmdline), Ok("\n".to_string()));
    assert!(procfs.set_cmdline("console=ttyS0 root=/dev/vda rw").is_ok());
    assert_eq!(
        read_all(&procfs, ProcFile::Cmdline),
        Ok("console=ttyS0 root=/dev/vda rw\n".to_string())
    );
    assert_eq!(procfs.set_cmdline("bad\0arg"), Err(Errno::Einval));
}

#[test]
fn meminfo_cpuinfo_uptime_stat_render_expected_fields() {
    let mut procfs = Procfs::new();
    procfs.set_meminfo(MemSnapshot {
        mem_total_kb: 524_288,
        mem_free_kb: 400_000,
        mem_available_kb: 420_000,
        buffers_kb: 8_192,
        cached_kb: 16_384,
        swap_total_kb: 65_536,
        swap_free_kb: 65_536,
    });
    let mem = read_all(&procfs, ProcFile::Meminfo).unwrap_or_default();
    assert!(mem.contains("MemTotal:"));
    assert!(mem.contains("524288 kB"));
    assert!(mem.contains("SwapFree:"));

    let cpu = CpuSnapshot {
        processor_count: 2,
        vendor: FixedText::try_from_str("Ferrux").unwrap_or_default(),
        model_name: FixedText::try_from_str("Ferrux Test CPU").unwrap_or_default(),
        mhz: 3000,
        cache_size_kb: 8192,
    };
    procfs.set_cpuinfo(cpu);
    let cpu_text = read_all(&procfs, ProcFile::Cpuinfo).unwrap_or_default();
    assert!(cpu_text.contains("processor\t: 0"));
    assert!(cpu_text.contains("processor\t: 1"));
    assert!(cpu_text.contains("model name\t: Ferrux Test CPU"));

    procfs.set_uptime(UptimeSnapshot::from_ticks(
        LogicalTick(12_340_000_000),
        LogicalTick(9_050_000_000),
    ));
    assert_eq!(
        read_all(&procfs, ProcFile::Uptime),
        Ok("12.34 9.05\n".to_string())
    );

    procfs.set_stat(StatSnapshot {
        user: 100,
        nice: 2,
        system: 30,
        idle: 900,
        iowait: 4,
        irq: 1,
        softirq: 5,
        intr: 42,
        ctxt: 1337,
        btime: 1_700_000_000,
        processes: 7,
        procs_running: 1,
        procs_blocked: 0,
    });
    let stat = read_all(&procfs, ProcFile::Stat).unwrap_or_default();
    assert!(stat.contains("cpu  100 2 30 900 4 1 5 0 0 0\n"));
    assert!(stat.contains("ctxt 1337\n"));
    assert!(stat.contains("processes 7\n"));
}

#[test]
fn maps_mounts_and_self_status_render_and_resolve_paths() {
    let mut procfs = Procfs::new();
    let rx = ProtFlags {
        read: true,
        write: false,
        exec: true,
    };
    let map = MapEntry::new(
        VirtAddr(0x0040_0000),
        VirtAddr(0x0040_2000),
        rx,
        true,
        0,
        "/sbin/init",
    );
    assert!(map.is_ok());
    if let Ok(entry) = map {
        assert!(procfs.add_map(entry).is_ok());
    }
    let maps = read_all(&procfs, ProcFile::Maps).unwrap_or_default();
    assert!(maps.contains("00400000-00402000 r-xp 00000000 00:00 0 /sbin/init\n"));

    let mount = MountEntry::new("proc", "/proc", "proc", "rw,nosuid,nodev,noexec");
    assert!(mount.is_ok());
    if let Ok(entry) = mount {
        assert!(procfs.add_mount(entry).is_ok());
    }
    let mounts = read_all(&procfs, ProcFile::Mounts).unwrap_or_default();
    assert_eq!(mounts, "proc /proc proc rw,nosuid,nodev,noexec 0 0\n");

    let status_cfg = SelfStatus {
        name: FixedText::try_from_str("sh").unwrap_or_default(),
        state: TaskState::Sleeping,
        tgid: Pid(42),
        pid: Pid(42),
        ppid: Pid(1),
        tracer_pid: Pid(0),
        uid: Uid(1000),
        euid: Uid(1000),
        gid: Gid(1000),
        egid: Gid(1000),
        threads: 1,
        vm_size_kb: 4096,
        vm_rss_kb: 1024,
    };
    procfs.set_self_status(status_cfg);
    let status = read_all(&procfs, ProcFile::SelfStatus).unwrap_or_default();
    assert!(status.contains("Name:\tsh\n"));
    assert!(status.contains("State:\tS (sleeping)\n"));
    assert!(status.contains("Pid:\t42\n"));
    assert!(status.contains("PPid:\t1\n"));
    assert!(status.contains("Uid:\t1000\t1000\t1000\t1000\n"));

    let mut buf = [0u8; 64];
    assert!(procfs.read_path("/proc/version", 0, &mut buf).is_ok());
    assert!(procfs.read_path("self/status", 0, &mut buf).is_ok());
    assert!(procfs.read_path("self/maps", 0, &mut buf).is_ok());
    assert!(procfs.read_path("self/mounts", 0, &mut buf).is_ok());
    assert_eq!(
        procfs.read_path("/proc/nonexistent", 0, &mut buf),
        Err(Errno::Enoent)
    );
}

#[test]
fn offset_eof_semantics_and_render_len_match_exactly() {
    let mut procfs = Procfs::new();
    let _ = procfs.set_cmdline("quiet loglevel=3");

    for file in ProcFile::ALL {
        let full = read_all(&procfs, file).unwrap_or_default();
        let expected_len = procfs.render_len(file).unwrap_or(usize::MAX);
        assert_eq!(full.len(), expected_len);

        let mut buf = [0u8; 16];
        assert_eq!(procfs.read_file(file, expected_len, &mut buf), Ok(0));
        assert_eq!(
            procfs.read_file(file, expected_len.saturating_add(50), &mut buf),
            Ok(0)
        );
        assert_eq!(procfs.read_file(file, 0, &mut []), Ok(0));
    }
}

#[test]
fn capacity_limits_and_map_validation() {
    let mut procfs = Procfs::new();
    let ro = ProtFlags {
        read: true,
        write: false,
        exec: false,
    };
    assert_eq!(
        MapEntry::new(VirtAddr(0x2000), VirtAddr(0x2000), ro, true, 0, "bad"),
        Err(Errno::Einval)
    );

    for i in 0..MAX_MAPS {
        let start = u64::try_from(i)
            .unwrap_or(0)
            .saturating_add(1)
            .saturating_mul(0x1000);
        let end = start.saturating_add(0x1000);
        if let Ok(entry) = MapEntry::new(VirtAddr(start), VirtAddr(end), ro, true, 0, "") {
            assert!(procfs.add_map(entry).is_ok());
        }
    }
    assert_eq!(procfs.map_count(), MAX_MAPS);
    if let Ok(extra) = MapEntry::new(
        VirtAddr(0x9000_0000),
        VirtAddr(0x9000_1000),
        ro,
        true,
        0,
        "",
    ) {
        assert_eq!(procfs.add_map(extra), Err(Errno::Enospc));
    }

    for _ in 0..MAX_MOUNTS {
        if let Ok(entry) = MountEntry::new("tmpfs", "/tmp", "tmpfs", "rw") {
            assert!(procfs.add_mount(entry).is_ok());
        }
    }
    assert_eq!(procfs.mount_count(), MAX_MOUNTS);
    if let Ok(extra) = MountEntry::new("tmpfs", "/run", "tmpfs", "rw") {
        assert_eq!(procfs.add_mount(extra), Err(Errno::Enospc));
    }
}

#[test]
fn hash_state_is_deterministic_and_sensitive_to_changes() {
    let mut a = Procfs::new();
    let mut b = Procfs::new();
    assert_eq!(a.hash_state(), b.hash_state());

    let _ = a.set_cmdline("init=/bin/sh");
    assert_ne!(a.hash_state(), b.hash_state());

    let _ = b.set_cmdline("init=/bin/sh");
    assert_eq!(a.hash_state(), b.hash_state());

    a.set_uptime(UptimeSnapshot {
        uptime_secs: 1,
        uptime_centisecs: 50,
        idle_secs: 0,
        idle_centisecs: 25,
    });
    assert_ne!(a.hash_state(), b.hash_state());
}
