//! Carga de las sondas y lectura de lo que emiten.
use aya::maps::{HashMap as BpfHash, MapData, PerCpuArray, RingBuf};
use aya::programs::{BtfTracePoint, TracePoint};
use aya::{Btf, Ebpf, EbpfLoader, Pod};

#[cfg(target_arch = "x86_64")]
static OBJ: &[u8] = aya::include_bytes_aligned!("../bpf/blackbox.x86_64.o");
#[cfg(target_arch = "aarch64")]
static OBJ: &[u8] = aya::include_bytes_aligned!("../bpf/blackbox.aarch64.o");

pub const EXEC: u32 = 1;
pub const EXIT: u32 = 2;
pub const SIGNAL: u32 = 3;
pub const OOM: u32 = 4;
pub const SOCK: u32 = 5;
pub const ERR: u32 = 6;

/// Mismo layout que `struct event` en C.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Raw {
    pub ts: u64,
    pub kind: u32,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub loginuid: u32,
    pub a: i32,
    pub b: i32,
    pub n: u32,
    pub sport: u16,
    pub dport: u16,
    pub family: u16,
    pub pad: u16,
    pub addr: [u8; 16],
    pub comm: [u8; 16],
    pub data: [u8; 256],
    pub cg: [u8; 80],
    pub netns: u32,
    pub pad2: u32,
}

impl Raw {
    pub fn comm(&self) -> String { cstr(&self.comm) }
    pub fn text(&self) -> String { cstr(&self.data) }
    pub fn ip(&self) -> String { fmt_ip(self.family, &self.addr) }
    pub fn dev(&self) -> u32 { u32::from_ne_bytes(self.addr[..4].try_into().unwrap()) }
    pub fn login(&self) -> Option<u32> { (self.loginuid != u32::MAX).then_some(self.loginuid) }
}

pub fn fmt_ip(family: u16, a: &[u8; 16]) -> String {
    if family == 2 {
        return format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]);
    }
    let v6 = std::net::Ipv6Addr::from(*a);
    v6.to_ipv4_mapped().map_or_else(|| v6.to_string(), |v4| v4.to_string())
}

pub fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct WKey { pub pid: u32, pub dev: u32 }
unsafe impl Pod for WKey {}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WVal { pub bytes: u64, pub creates: u64, pub comm: [u8; 16] }
unsafe impl Pod for WVal {}

pub struct Probes {
    ring: RingBuf<MapData>,
    writes: BpfHash<MapData, WKey, WVal>,
    drops: PerCpuArray<MapData, u64>,
    _bpf: Ebpf, // al soltarse se desenganchan las sondas
}

impl Probes {
    pub fn load() -> Result<Probes, String> {
        // Dentro de un espacio de PIDs propio, los del kernel no son los de /proc.
        let ns = std::fs::read_link("/proc/self/ns/pid").map_err(|e| e.to_string())?;
        if ns.to_string_lossy() != "pid:[4026531836]" {
            return Err("en un contenedor con PIDs propios (usa --pid=host)".into());
        }
        let mut bpf = EbpfLoader::new().load(OBJ).map_err(|e| chain(&e))?;
        for (cat, name, prog) in [
            ("sched", "sched_process_exec", "bb_exec"),
            ("sched", "sched_process_exit", "bb_exit"),
            ("signal", "signal_generate", "bb_signal"),
            ("oom", "mark_victim", "bb_oom"),
            ("sock", "inet_sock_set_state", "bb_sock"),
        ] {
            let p: &mut TracePoint = bpf.program_mut(prog).ok_or("sonda ausente")?.try_into().map_err(|e| chain(&e))?;
            p.load().map_err(|e| format!("{prog}: {}", chain(&e)))?;
            p.attach(cat, name).map_err(|e| format!("{prog}: {}", chain(&e)))?;
        }
        let btf = Btf::from_sys_fs().map_err(|e| chain(&e))?;
        let p: &mut BtfTracePoint = bpf.program_mut("bb_sysexit").ok_or("sonda ausente")?.try_into().map_err(|e| chain(&e))?;
        p.load("sys_exit", &btf).map_err(|e| format!("bb_sysexit: {}", chain(&e)))?;
        p.attach().map_err(|e| format!("bb_sysexit: {}", chain(&e)))?;
        let mut take = |n: &str| bpf.take_map(n).ok_or(format!("falta el mapa {n}"));
        Ok(Probes {
            ring: take("EVENTS")?.try_into().map_err(|e| chain(&e))?,
            writes: take("WRITES")?.try_into().map_err(|e| chain(&e))?,
            drops: take("DROPS")?.try_into().map_err(|e| chain(&e))?,
            _bpf: bpf,
        })
    }

    pub fn drain(&mut self, mut f: impl FnMut(&Raw)) {
        while let Some(item) = self.ring.next() {
            if item.len() >= std::mem::size_of::<Raw>() {
                let raw = unsafe { std::ptr::read_unaligned(item.as_ptr() as *const Raw) };
                f(&raw);
            }
        }
    }

    /// Bytes escritos y archivos creados por proceso y dispositivo (acumulado).
    pub fn writes(&self) -> Vec<(WKey, WVal)> {
        self.writes.iter().flatten().collect()
    }
    pub fn forget_write(&mut self, k: &WKey) {
        let _ = self.writes.remove(k);
    }
    pub fn dropped(&self) -> u64 {
        self.drops.get(&0, 0).map_or(0, |v| v.iter().sum())
    }
}

/// Error con todas sus causas: el del verificador va al final.
fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s += &format!(": {c}");
        cur = c.source();
    }
    s
}
