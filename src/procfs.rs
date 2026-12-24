//! Lectura de /proc y /sys. Un proceso puede morir a mitad de lectura: todo
//! devuelve `Option` y lo que falta, falta.
use crate::model::{Listener, Proc};
use std::collections::HashMap;
use std::collections::BTreeMap;
use std::fs;
use std::sync::OnceLock;

fn hz() -> i64 {
    static HZ: OnceLock<i64> = OnceLock::new();
    *HZ.get_or_init(|| unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1))
}

/// Arranque de la máquina en ms, estimado con relojes (btime redondea a segundos).
fn boot_ms() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    crate::util::now_ms() - (ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000)
}

pub struct Stat { pub comm: String, pub ppid: u32, pub ticks: i64, pub threads: i64, pub start: i64, pub rss_kb: i64, pub kthread: bool }

pub fn stat(pid: u32) -> Option<Stat> {
    let s = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let s = String::from_utf8_lossy(&s);
    // El nombre puede contener espacios y paréntesis: se corta por el último ')'.
    let (a, b) = (s.find('(')?, s.rfind(')')?);
    let f: Vec<&str> = s[b + 1..].split_whitespace().collect();
    let n = |i: usize| f.get(i).and_then(|x| x.parse::<i64>().ok());
    static PAGE_KB: OnceLock<i64> = OnceLock::new();
    let page = *PAGE_KB.get_or_init(|| unsafe { libc::sysconf(libc::_SC_PAGESIZE) } / 1024);
    if matches!(f.first(), Some(&"Z" | &"X")) {
        return None; // zombi: ya terminó, solo falta que su padre lo recoja
    }
    Some(Stat {
        comm: s[a + 1..b].to_string(),
        ppid: n(1)? as u32,
        kthread: n(6)? & 0x0020_0000 != 0,
        ticks: n(11)? + n(12)?,
        threads: n(17)?,
        start: n(19)?,
        rss_kb: n(21)? * page,
    })
}

pub fn pids() -> Vec<u32> {
    fs::read_dir("/proc")
        .map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
        .unwrap_or_default()
}

pub fn cmdline(pid: u32) -> Option<Vec<String>> {
    let b = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let v = split_args(&b);
    (!v.is_empty()).then_some(v)
}
pub fn split_args(b: &[u8]) -> Vec<String> {
    let b = b.strip_suffix(b"\0").unwrap_or(b);
    if b.is_empty() {
        return vec![];
    }
    b.split(|c| *c == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
}

/// Unidad de systemd o contenedor al que pertenece.
pub fn unit(pid: u32) -> Option<String> {
    Some(unit_of(&fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?))
}
pub fn unit_of(cg: &str) -> String {
    for line in cg.lines() {
        let path = line.splitn(3, ':').nth(2).unwrap_or("");
        for part in path.rsplit('/') {
            let id = part.trim_start_matches("docker-").trim_start_matches("libpod-").trim_start_matches("cri-containerd-").trim_end_matches(".scope");
            if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return container_name(id);
            }
            if part.ends_with(".service") && !part.starts_with("user@") {
                return part.to_string();
            }
            if part.ends_with(".scope") && part.starts_with("session-") {
                return part.to_string();
            }
        }
    }
    String::new()
}
fn container_name(id: &str) -> String {
    use std::sync::Mutex;
    static KNOWN: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(n) = known.get(id) {
        return format!("docker:{n}");
    }
    match docker_name(id).or_else(|| podman_name(id)) {
        Some(n) => {
            if known.len() > 4096 {
                known.clear();
            }
            known.insert(id.into(), n.clone());
            format!("docker:{n}")
        }
        None => format!("docker:{}", &id[..12]),
    }
}
fn docker_name(id: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(&fs::read(format!("/var/lib/docker/containers/{id}/config.v2.json")).ok()?).ok()?;
    Some(v["Name"].as_str()?.trim_start_matches('/').to_string())
}
/// Podman guarda una lista por usuario: la de root y la de cada uno en su casa.
fn podman_name(id: &str) -> Option<String> {
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let homes = passwd.lines().filter_map(|l| l.split(':').nth(5)).filter(|h| h.len() > 1).map(|h| format!("{h}/.local/share"));
    std::iter::once("/var/lib".to_string()).chain(homes).find_map(|d| {
        let v: serde_json::Value = serde_json::from_slice(&fs::read(format!("{d}/containers/storage/overlay-containers/containers.json")).ok()?).ok()?;
        let c = v.as_array()?.iter().find(|c| c["id"].as_str() == Some(id))?;
        Some(c["names"][0].as_str()?.to_string())
    })
}

pub fn read_proc(pid: u32, st: &Stat) -> Proc {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let uid = status.lines().find_map(|l| l.strip_prefix("Uid:")?.split_whitespace().next()?.parse().ok());
    let login = fs::read_to_string(format!("/proc/{pid}/loginuid")).ok().and_then(|s| s.trim().parse().ok());
    Proc {
        pid,
        ppid: st.ppid,
        comm: st.comm.clone(),
        cmd: cmdline(pid).map_or_else(String::new, |a| crate::redact::args(&a)),
        uid: uid.unwrap_or(0),
        login: login.filter(|l| *l != u32::MAX),
        unit: unit(pid).unwrap_or_default(),
        start: boot_ms() + st.start * 1000 / hz(),
    }
}

/// Contadores que se convierten en ritmos comparando con la lectura anterior.
#[derive(Default)]
pub struct Rates { prev: HashMap<String, i64>, cur: HashMap<String, i64> }
impl Rates {
    fn delta(&mut self, name: &str, v: i64) -> Option<i64> {
        self.cur.insert(name.to_string(), v);
        self.prev.get(name).map(|p| (v - p).max(0))
    }
    pub fn turn(&mut self) {
        self.prev = std::mem::take(&mut self.cur);
    }
}

pub type Out = Vec<(String, i64)>;

fn kv(path: &str) -> HashMap<String, i64> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            Some((f.next()?.trim_end_matches(':').to_string(), f.next()?.parse().ok()?))
        })
        .collect()
}

/// Métricas de la máquina. Porcentajes en centésimas, tamaños en bytes o KB/s.
pub fn system(r: &mut Rates, dt_ms: i64, out: &mut Out) {
    let dt = dt_ms.max(1);
    let mut put = |n: &str, v: i64| out.push((n.to_string(), v));
    if let Ok(s) = fs::read_to_string("/proc/stat") {
        if let Some(l) = s.lines().next() {
            let v: Vec<i64> = l.split_whitespace().skip(1).take(8).filter_map(|x| x.parse().ok()).collect();
            let d: Vec<Option<i64>> = v.iter().enumerate().map(|(i, x)| r.delta(&format!("cpu{i}"), *x)).collect();
            if let Some(d) = d.into_iter().collect::<Option<Vec<i64>>>().filter(|d| d.len() == 8) {
                let total = d.iter().sum::<i64>().max(1);
                let pct = |x: i64| round(x * 10_000 / total, 50);
                put("cpu.user", pct(d[0] + d[1]));
                put("cpu.sys", pct(d[2] + d[5] + d[6]));
                put("cpu.iowait", pct(d[4]));
                put("cpu.steal", pct(d[7]));
            }
        }
    }
    if let Ok(s) = fs::read_to_string("/proc/loadavg") {
        if let Some(l) = s.split(' ').next().and_then(|x| x.parse::<f64>().ok()) {
            put("load", (l * 100.0) as i64);
        }
    }
    let m = kv("/proc/meminfo");
    for (n, k) in [("mem.total", "MemTotal"), ("mem.avail", "MemAvailable"), ("swap.total", "SwapTotal"), ("swap.free", "SwapFree")] {
        if let Some(v) = m.get(k) {
            put(n, round(*v, 1024) * 1024);
        }
    }
    for res in ["cpu", "memory", "io"] {
        for l in fs::read_to_string(format!("/proc/pressure/{res}")).unwrap_or_default().lines() {
            let kind = l.split(' ').next().unwrap_or("");
            if let Some(us) = l.rsplit('=').next().and_then(|x| x.parse().ok()) {
                if let Some(d) = r.delta(&format!("psi.{res}.{kind}"), us) {
                    put(&format!("psi.{res}.{kind}"), round((d * 10 / dt).min(10_000), 50));
                }
            }
        }
    }
    for l in fs::read_to_string("/proc/diskstats").unwrap_or_default().lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        let Some(dev) = f.get(2).filter(|d| !d.starts_with("loop") && !d.starts_with("ram") && fs::metadata(format!("/sys/block/{d}")).is_ok()) else { continue };
        for (i, n, mul) in [(5, "read", 512), (9, "write", 512), (12, "busy", 10_000)] {
            let Some(v) = f.get(i).and_then(|x| x.parse::<i64>().ok()) else { continue };
            if let Some(d) = r.delta(&format!("disk.{dev}.{n}"), v) {
                let v = if n == "busy" { round((d * mul / dt).min(10_000), 50) } else { round(d * mul * 1000 / dt, 4096) };
                put(&format!("disk.{dev}.{n}"), v);
            }
        }
    }
    for l in fs::read_to_string("/proc/net/dev").unwrap_or_default().lines().skip(2) {
        let Some((ifc, rest)) = l.split_once(':') else { continue };
        let (ifc, f) = (ifc.trim(), rest.split_whitespace().filter_map(|x| x.parse::<i64>().ok()).collect::<Vec<_>>());
        if ifc.starts_with("veth") || f.len() < 12 {
            continue;
        }
        for (n, v, mul) in [("rx", f[0], 1000), ("tx", f[8], 1000), ("err", f[2] + f[3] + f[10] + f[11], 1)] {
            if let Some(d) = r.delta(&format!("net.{ifc}.{n}"), v) {
                put(&format!("net.{ifc}.{n}"), if mul == 1 { d } else { round(d * mul / dt, 256) });
            }
        }
    }
    for (file, proto, key, name) in [
        ("/proc/net/snmp", "Tcp:", "RetransSegs", "tcp.retrans"),
        ("/proc/net/snmp", "Tcp:", "CurrEstab", "tcp.estab"),
        ("/proc/net/netstat", "TcpExt:", "ListenOverflows", "tcp.overflow"),
    ] {
        let s = fs::read_to_string(file).unwrap_or_default();
        let mut rows = s.lines().filter(|l| l.starts_with(proto));
        let (Some(h), Some(v)) = (rows.next(), rows.next()) else { continue };
        let Some(v) = h.split(' ').zip(v.split(' ')).find(|(h, _)| *h == key).and_then(|(_, v)| v.parse().ok()) else { continue };
        if name == "tcp.estab" {
            put(name, v);
        } else if let Some(d) = r.delta(name, v) {
            put(name, d);
        }
    }
    let f: Vec<i64> = fs::read_to_string("/proc/sys/fs/file-nr").unwrap_or_default().split_whitespace().filter_map(|x| x.parse().ok()).collect();
    if let [used, _, max] = f[..] {
        put("files.used", round(used, 32));
        put("files.max", max);
    }
}

fn round(v: i64, step: i64) -> i64 { (v + step / 2) / step * step }

/// Montajes que no son discos del servidor. Se compara por tramos: /snapshots sí lo es.
fn virtual_mount(path: &str) -> bool {
    ["/proc", "/sys", "/dev", "/snap", "/run/credentials", "/run/user"].iter().any(|p| std::path::Path::new(path).starts_with(p))
        || path.starts_with("/var/lib/docker/") // la propia /var/lib/docker puede ser un disco
}

pub struct Mount { pub path: String, pub dev: u32 }

/// Sistemas de archivos con disco detrás. Los de red se omiten a propósito: si el
/// servidor no responde, consultarlos dejaría colgado al grabador.
pub fn mounts() -> Vec<Mount> {
    let mut out: Vec<Mount> = vec![];
    for l in fs::read_to_string("/proc/self/mountinfo").unwrap_or_default().lines() {
        let Some((a, b)) = l.split_once(" - ") else { continue };
        let a: Vec<&str> = a.split(' ').collect();
        let fst = b.split(' ').next().unwrap_or("");
        if !matches!(fst, "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "f2fs" | "zfs" | "vfat" | "tmpfs" | "overlay" | "bcachefs" | "jfs" | "reiserfs" | "ntfs3") || a.len() < 6 {
            continue;
        }
        let path = unescape(a[4]);
        if virtual_mount(&path) || a[5].split(',').any(|o| o == "ro") {
            continue;
        }
        let Some((ma, mi)) = a[2].split_once(':').and_then(|(x, y)| Some((x.parse::<u32>().ok()?, y.parse::<u32>().ok()?))) else { continue };
        let dev = ma << 20 | mi; // dev_t interno del kernel, como lo ve eBPF
        out.retain(|m| m.path != path); // un montaje tapa al anterior
        if !out.iter().any(|m| m.dev == dev) {
            out.push(Mount { path, dev });
        }
    }
    out
}

fn unescape(s: &str) -> String {
    s.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")
}

pub fn fs_usage(mounts: &[Mount], out: &mut Out) {
    for m in mounts {
        let Ok(c) = std::ffi::CString::new(m.path.as_str()) else { continue };
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 || s.f_blocks == 0 {
            continue;
        }
        let b = s.f_frsize as i64;
        out.push((format!("fs.{}.total", m.path), s.f_blocks as i64 * b));
        out.push((format!("fs.{}.avail", m.path), s.f_bavail as i64 * b));
        if s.f_files > 0 {
            out.push((format!("fs.{}.inodes", m.path), s.f_files as i64));
            out.push((format!("fs.{}.ifree", m.path), s.f_ffree as i64));
        }
    }
}

pub fn process(pid: u32, st: &Stat, r: &mut Rates, dt_ms: i64, out: &mut Out) {
    if let Some(d) = r.delta(&format!("p{pid}"), st.ticks) {
        out.push((format!("p.{pid}.cpu"), round(d * 1000 / hz() * 10_000 / dt_ms.max(1), 50)));
    }
    out.push((format!("p.{pid}.rss"), round(st.rss_kb, 256) * 1024));
    if st.threads > 32 {
        out.push((format!("p.{pid}.threads"), round(st.threads, 8)));
    }
}

pub fn fds(pid: u32) -> Option<i64> {
    // Desde Linux 6.2, el tamaño del directorio es el número de descriptores.
    let m = fs::metadata(format!("/proc/{pid}/fd")).ok()?;
    if m.len() > 0 {
        return Some(m.len() as i64);
    }
    Some(fs::read_dir(format!("/proc/{pid}/fd")).ok()?.count() as i64)
}
pub fn fd_limit(pid: u32) -> Option<i64> {
    let s = fs::read_to_string(format!("/proc/{pid}/limits")).ok()?;
    s.lines().find(|l| l.starts_with("Max open files"))?.split_whitespace().nth(3)?.parse().ok()
}

/// Archivo más grande que el proceso tiene abierto para escribir en ese montaje.
pub fn biggest_open(pid: u32, dev: u32) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let mut best: Option<(u64, String)> = None;
    for e in fs::read_dir(format!("/proc/{pid}/fd")).ok()?.flatten().take(2048) {
        let Ok(m) = fs::metadata(e.path()) else { continue };
        let d = libc::major(m.dev()) << 20 | libc::minor(m.dev());
        if !m.is_file() || d != dev || best.as_ref().is_some_and(|b| b.0 >= m.len()) {
            continue;
        }
        let info = fs::read_to_string(format!("/proc/{pid}/fdinfo/{}", e.file_name().to_string_lossy())).unwrap_or_default();
        let flags = info.lines().find_map(|l| u32::from_str_radix(l.strip_prefix("flags:")?.trim(), 8).ok()).unwrap_or(0);
        if flags & 3 != 0 {
            best = fs::read_link(e.path()).ok().map(|p| (m.len(), p.to_string_lossy().into_owned())).or(best);
        }
    }
    best.map(|b| b.1)
}

/// Espacio de red del proceso.
pub fn netns(pid: u32) -> Option<u32> {
    fs::read_link(format!("/proc/{pid}/ns/net")).ok()?.to_str()?.strip_prefix("net:[")?.strip_suffix(']')?.parse().ok()
}

pub fn listeners() -> Vec<Listener> {
    let mut by_inode: HashMap<u64, (u16, String, u32)> = HashMap::new();
    // Cada contenedor tiene su tabla: basta leerla desde uno de sus procesos.
    let me = std::process::id();
    let mut nets: BTreeMap<u32, u32> = BTreeMap::new();
    for pid in std::iter::once(me).chain(pids()) {
        if let Some(n) = netns(pid) {
            nets.entry(n).or_insert(pid);
        }
    }
    if nets.is_empty() {
        nets.insert(0, me);
    }
    for (ns, pid, file, v6) in nets.iter().flat_map(|(n, p)| [(*n, *p, "tcp", false), (*n, *p, "tcp6", true)]) {
        for l in fs::read_to_string(format!("/proc/{pid}/net/{file}")).unwrap_or_default().lines().skip(1) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 10 || f[3] != "0A" {
                continue;
            }
            let (Some((a, p)), Ok(ino)) = (f[1].split_once(':'), f[9].parse()) else { continue };
            let mut b = [0u8; 16];
            for (i, w) in a.as_bytes().chunks(8).enumerate().take(4) {
                let w = std::str::from_utf8(w).ok().and_then(|w| u32::from_str_radix(w, 16).ok()).unwrap_or(0);
                b[i * 4..i * 4 + 4].copy_from_slice(&w.to_ne_bytes());
            }
            by_inode.insert(ino, (u16::from_str_radix(p, 16).unwrap_or(0), crate::ebpf::fmt_ip(if v6 { 10 } else { 2 }, &b), ns));
        }
    }
    let mut out = vec![];
    if by_inode.is_empty() {
        return out;
    }
    for pid in pids() {
        let Ok(d) = fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for e in d.flatten() {
            let Ok(l) = fs::read_link(e.path()) else { continue };
            let Some(ino) = l.to_str().and_then(|s| s.strip_prefix("socket:[")?.strip_suffix(']')?.parse::<u64>().ok()) else { continue };
            if let Some((port, addr, ns)) = by_inode.remove(&ino) {
                let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default().trim().to_string();
                out.push(Listener { port, addr, pid, comm, ns });
            }
        }
    }
    out
}

pub fn links() -> HashMap<String, bool> {
    fs::read_dir("/sys/class/net")
        .map(|d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| !n.starts_with("veth"))
                .filter_map(|n| {
                    let f = fs::read_to_string(format!("/sys/class/net/{n}/flags")).ok()?;
                    let up = u32::from_str_radix(f.trim().trim_start_matches("0x"), 16).ok()? & 1 == 1;
                    let oper = fs::read_to_string(format!("/sys/class/net/{n}/operstate")).unwrap_or_default();
                    Some((n, up && oper.trim() != "down"))
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unidades() {
        assert_eq!(unit_of("0::/system.slice/nginx.service\n"), "nginx.service");
        assert_eq!(unit_of("0::/system.slice/system-getty.slice/getty@tty1.service"), "getty@tty1.service");
        assert_eq!(unit_of("0::/user.slice/user-1000.slice/session-3.scope"), "session-3.scope");
        let id = "a".repeat(64);
        assert_eq!(unit_of(&format!("0::/system.slice/docker-{id}.scope")), "docker:aaaaaaaaaaaa");
        assert_eq!(unit_of(&format!("0::/machine.slice/libpod-{id}.scope/container")), "docker:aaaaaaaaaaaa");
        assert_eq!(unit_of("0::/"), "");
    }
    #[test]
    fn montajes() {
        for m in ["/", "/snapshots", "/system", "/devel", "/processed", "/var/lib/docker"] {
            assert!(!virtual_mount(m), "{m}");
        }
        for m in ["/snap/core/1", "/sys/fs/cgroup", "/dev", "/dev/shm", "/var/lib/docker/overlay2/x"] {
            assert!(virtual_mount(m), "{m}");
        }
    }
    #[test]
    fn yo_mismo() {
        let me = std::process::id();
        let st = stat(me).unwrap();
        let p = read_proc(me, &st);
        assert!(p.cmd.contains("blackbox") && (crate::util::now_ms() - p.start).abs() < 600_000);
        assert!(fds(me).unwrap() > 2 && fd_limit(me).unwrap() > 2);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert!(listeners().iter().any(|x| x.port == port && x.pid == me && x.addr == "127.0.0.1" && Some(x.ns) == netns(me)));
        assert_eq!(split_args(b"a\0\0b\0"), ["a", "", "b"]);
    }
}
