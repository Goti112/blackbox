//! Bucle de grabación: une sondas, /proc, archivos y logs en una sola línea de tiempo.
use crate::ebpf::{self, Probes, Raw, WKey};
use crate::fswatch::Watcher;
use crate::model::*;
use crate::procconn::ProcConn;
use crate::procfs::{self, Mount, Rates};
use crate::store::{Limits, Writer};
use crate::util::{now_ms, mono_ns};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver};
use std::time::{Duration, Instant};

pub struct Config {
    pub dir: PathBuf,
    pub interval_ms: i64,
    pub limits: Limits,
    pub watch: Vec<PathBuf>,
    pub logs: Vec<String>,
    pub no_ebpf: bool,
    pub quiet: bool,
}

static QUIT: AtomicBool = AtomicBool::new(false);
extern "C" fn on_signal(_: libc::c_int) { QUIT.store(true, Ordering::Relaxed) }

/// Escrituras menores no se registran hasta acumularse.
const WRITE_MIN: u64 = 1 << 20;
const CREATE_MIN: u64 = 200;

struct Entry { p: Proc, dead: Option<Instant>, fd_max: i64 }

struct Recorder {
    w: Writer,
    procs: HashMap<u32, Entry>,
    listeners: Vec<Listener>,
    /// Hasta cuándo pudo ver el recorrido inicial lo mismo que cuentan las sondas.
    scanned: i64,
    host: String,
    told_full: bool,
    probes: Option<Probes>,
    users: Vec<(u32, String)>,
    conn: Option<ProcConn>,
    fsw: Watcher,
    mounts: Vec<Mount>,
    written: HashMap<WKey, (u64, u64)>,
    io_prev: HashMap<u32, u64>,
    links: HashMap<String, bool>,
    dropped: u64,
    me: u32,
}

pub fn run(cfg: Config) -> Result<(), String> {
    let began = now_ms(); // antes que cualquier hilo que pueda generar eventos
    // Cuando falta memoria el kernel desaloja el código de los programas, y es
    // justo entonces cuando hay que seguir midiendo. Solo se ancla lo que se usa.
    unsafe {
        let all = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
        if libc::setrlimit(libc::RLIMIT_MEMLOCK, &all) == 0 {
            libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT);
        }
    }
    unsafe {
        let h = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::signal(libc::SIGTERM, h);
        libc::signal(libc::SIGINT, h);
        // La grabación debe sobrevivir a una máquina sin memoria.
        let _ = std::fs::write("/proc/self/oom_score_adj", "-900");
        libc::setpriority(libc::PRIO_PROCESS, 0, -5);
    }
    let w = Writer::open(&cfg.dir, cfg.limits, now_ms()).map_err(|e| format!("{}: {e}", cfg.dir.display()))?;
    let (probes, why) = if cfg.no_ebpf {
        (None, "desactivado con --no-ebpf".to_string())
    } else {
        match Probes::load() {
            Ok(p) => (Some(p), String::new()),
            Err(e) => (None, e),
        }
    };
    let conn = if probes.is_none() { ProcConn::open().ok() } else { None };
    let mut roots: Vec<PathBuf> = ["/etc", "/var/spool/cron", "/usr/local/bin", "/usr/local/sbin", "/usr/local/etc"].iter().map(PathBuf::from).collect();
    roots.extend(cfg.watch);
    roots.retain(|r| r.is_dir());
    let fsw = Watcher::new(&roots);
    let (tx, rx) = sync_channel::<Event>(10_000);
    let journal = crate::logs::journal(tx.clone());
    let kmsg = crate::logs::kernel(tx.clone());
    let mut logs = cfg.logs;
    logs.extend(["/var/log/*/error.log", "/var/log/*/*.err", "/var/log/postgresql/*.log", "/var/log/mysql/*.log", "/var/log/php*.log"].map(String::from));
    if !journal {
        logs.extend(["/var/log/syslog", "/var/log/messages", "/var/log/auth.log", "/var/log/cron.log"].map(String::from));
    }
    crate::logs::files(logs, tx);

    let ebpf_on = probes.is_some();
    let mut r = Recorder {
        w, probes, users: Default::default(), conn, fsw, procs: HashMap::new(), listeners: vec![], scanned: 0, host: read1("/proc/sys/kernel/hostname"), told_full: false, mounts: procfs::mounts(),
        written: HashMap::new(), io_prev: HashMap::new(), links: procfs::links(), dropped: 0, me: std::process::id(),
    };
    if !cfg.quiet {
        let on = |b| if b { "sí" } else { "no" };
        eprintln!("blackbox {} grabando en {}", env!("CARGO_PKG_VERSION"), cfg.dir.display());
        eprintln!("  eBPF: {}{}", on(ebpf_on), if ebpf_on { String::new() } else { format!(" ({why}); se usará {}, con menos detalle", if r.conn.is_some() { "el proc connector" } else { "solo /proc" }) });
        eprintln!("  autoría de cambios: {}  ·  {} directorios vigilados", on(r.fsw.has_author()), r.fsw.count());
        eprintln!("  journal: {}  ·  kernel: {}", on(journal), on(kmsg));
    }
    let start = Event { t: began, pid: r.me, k: Kind::Start {
        version: env!("CARGO_PKG_VERSION").into(),
        host: r.host.clone(),
        kernel: read1("/proc/sys/kernel/osrelease"),
        boot: read1("/proc/sys/kernel/random/boot_id"),
        ebpf: ebpf_on,
    } };
    r.w.event(&start);
    r.first_scan();
    r.main_loop(&rx, cfg.interval_ms);
    r.w.event(&Event { t: now_ms(), pid: r.me, k: Kind::Stop });
    r.w.close(now_ms());
    Ok(())
}

fn read1(p: &str) -> String { std::fs::read_to_string(p).unwrap_or_default().trim().to_string() }

impl Recorder {
    fn ev(&mut self, t: i64, pid: u32, k: Kind) { self.w.event(&Event { t, pid, k }) }

    /// ¿Avisa el kernel de los procesos, o hay que descubrirlos mirando?
    fn live(&self) -> bool { self.probes.is_some() || self.conn.is_some() }

    fn first_scan(&mut self) {
        for pid in procfs::pids() {
            if let Some(st) = procfs::stat(pid).filter(|s| !s.kthread) {
                let p = procfs::read_proc(pid, &st);
                self.watch_args(&p);
                self.procs.insert(pid, Entry { p, dead: None, fd_max: procfs::fd_limit(pid).unwrap_or(0) });
            }
        }
        self.listeners = procfs::listeners();
        self.scanned = now_ms();
        // Lo ya escrito antes de empezar no cuenta.
        if self.probes.is_none() {
            self.poll_io(now_ms(), true);
        }
        self.snapshot();
    }

    fn snapshot(&mut self) {
        let procs = self.procs.values().filter(|e| e.dead.is_none()).map(|e| e.p.clone()).collect();
        let listeners = self.listeners.clone();
        self.ev(now_ms(), 0, Kind::Snapshot { procs, listeners, host: self.host.clone() });
        self.users = crate::util::local_users();
        self.ev(now_ms(), 0, Kind::Users { names: self.users.clone() });
    }

    fn main_loop(&mut self, rx: &Receiver<Event>, interval: i64) {
        let mut rates = Rates::default();
        let mut next = Instant::now();
        let mut last_tick = Instant::now();
        let mut wall = now_ms() - mono_ns() as i64 / 1_000_000;
        let mut round = 0u64;
        while !QUIT.load(Ordering::Relaxed) {
            self.drain(rx);
            if Instant::now() >= next {
                next = Instant::now() + Duration::from_millis(interval as u64);
                let dt = (last_tick.elapsed().as_millis() as i64).max(1);
                last_tick = Instant::now();
                let w = now_ms() - mono_ns() as i64 / 1_000_000;
                if (w - wall).abs() > 2000 {
                    self.ev(now_ms(), 0, Kind::Clock { delta: w - wall });
                }
                wall = w;
                self.tick(&mut rates, dt, round, rx);
                round += 1;
                let now = now_ms();
                if self.w.flush(now) && self.w.rotate(now).unwrap_or(false) {
                    self.snapshot();
                }
            }
            match &self.conn {
                Some(c) => c.wait(100),
                None => std::thread::sleep(Duration::from_millis(100)),
            }
        }
        self.drain(rx);
        self.report_writes(now_ms(), true);
    }

    fn drain(&mut self, rx: &Receiver<Event>) {
        let mut raws = vec![];
        if let Some(p) = &mut self.probes {
            p.drain(|r| raws.push(*r));
        }
        if let Some(c) = &self.conn {
            c.drain(|r| raws.push(r));
        }
        let off = now_ms() - mono_ns() as i64 / 1_000_000;
        for r in &raws {
            self.raw(r, r.ts as i64 / 1_000_000 + off);
        }
        // Después de las sondas: el autor del cambio ya está en la tabla.
        let changes = self.fsw.poll();
        self.file_changes(changes);
        while let Ok(e) = rx.try_recv() {
            self.w.event(&e);
        }
    }

    fn file_changes(&mut self, changes: Vec<crate::fswatch::Change>) {
        for c in changes {
            let (by, user) = match self.procs.get(&c.pid) {
                Some(_) => {
                    let ch = self.chain(c.pid);
                    let user = self.procs.get(&c.pid).map(|e| e.p.login.unwrap_or(e.p.uid));
                    (ch, user)
                }
                None => (String::new(), None),
            };
            self.ev(c.t, c.pid, Kind::File { path: c.path, op: c.op, by, user, diff: c.diff });
        }
    }

    /// Orden que hizo el cambio y quién la lanzó: `vim ← sudo ← bash ← sshd`.
    fn chain(&self, pid: u32) -> String {
        let mut out: Vec<String> = vec![];
        let mut cur = pid;
        while let Some(e) = self.procs.get(&cur) {
            if cur <= 1 || out.len() > 8 {
                break;
            }
            out.push(if out.is_empty() { crate::util::clip(&e.p.cmd, 120) } else { e.p.comm.clone() });
            cur = e.p.ppid;
        }
        out.join(" ← ")
    }

    fn unit_for(&self, r: &Raw) -> String {
        let (pid, ppid) = (r.pid, r.ppid);
        let k = procfs::unit_of(&format!("0::/{}", ebpf::cstr(&r.cg)));
        if !k.is_empty() {
            return k;
        }
        procfs::unit(pid).unwrap_or_else(|| self.procs.get(&ppid).map_or_else(String::new, |e| e.p.unit.clone()))
    }

    /// Añade un proceso visto sin exec previo (fork, o evento perdido).
    fn learn(&mut self, t: i64, p: Proc) {
        self.watch_args(&p);
        let info = ExecInfo { ppid: p.ppid, comm: p.comm.clone(), cmd: p.cmd.clone(), uid: p.uid, login: p.login, unit: p.unit.clone(), start: p.start };
        self.ev(t, p.pid, Kind::Exec { p: info });
        let fd_max = procfs::fd_limit(p.pid).unwrap_or(0);
        self.procs.insert(p.pid, Entry { p, dead: None, fd_max });
    }

    /// Vigila los archivos que aparecen en la línea de órdenes: scripts y configuración.
    fn watch_args(&mut self, p: &Proc) {
        if p.pid == self.me {
            return;
        }
        let args = procfs::cmdline(p.pid).unwrap_or_else(|| p.cmd.split(' ').map(String::from).collect());
        let cwd = std::fs::read_link(format!("/proc/{}/cwd", p.pid)).ok();
        for (i, a) in args.iter().enumerate().take(32) {
            // «--config=/ruta», «-c "/ruta x; y"»
            for tok in a.split(|c: char| c.is_whitespace() || "=;&|<>()\"'".contains(c)).filter(|t| t.len() > 1).take(32) {
                let path = PathBuf::from(tok);
                if path.is_absolute() {
                    self.fsw.add_file(&path);
                } else if tok.contains('.') || tok.contains('/') || i == 0 {
                    if let Some(c) = &cwd {
                        let clean: PathBuf = c.join(path).components().filter(|c| !matches!(c, std::path::Component::CurDir)).collect();
                        self.fsw.add_file(&clean);
                    }
                }
            }
        }
    }

    fn known(&mut self, r: &Raw, t: i64) {
        if self.procs.get(&r.pid).is_none_or(|e| e.dead.is_some()) {
            let p = match procfs::stat(r.pid) {
                Some(st) => procfs::read_proc(r.pid, &st),
                None => {
                    let parent = self.procs.get(&r.ppid).map(|e| e.p.clone()).unwrap_or_default();
                    Proc { pid: r.pid, ppid: r.ppid, comm: r.comm(), cmd: parent.cmd, uid: r.uid, login: r.login(), unit: parent.unit, start: t }
                }
            };
            self.learn(t, p);
        }
    }

    fn raw(&mut self, r: &Raw, t: i64) {
        if r.pid == self.me {
            return;
        }
        match r.kind {
            ebpf::EXEC if self.conn.is_some() => {
                // El aviso solo trae el PID. Si ya murió, no hay de dónde sacar más.
                if let Some(st) = procfs::stat(r.pid) {
                    let p = Proc { start: t, ..procfs::read_proc(r.pid, &st) };
                    self.learn(t, p);
                }
            }
            ebpf::EXEC => {
                let args = procfs::split_args(&r.data[..(r.n as usize).min(255)]);
                // La sonda copia 255 bytes como mucho: lo último puede estar a medias.
                let mut cmd = if r.n >= 255 { crate::redact::args_cut(&args) } else { crate::redact::args(&args) };
                if cmd.is_empty() {
                    cmd = r.comm();
                }
                let unit = self.unit_for(r);
                self.learn(t, Proc { pid: r.pid, ppid: r.ppid, comm: r.comm(), cmd, uid: r.uid, login: r.login(), unit, start: t });
            }
            ebpf::EXIT => {
                // Si dos hilos mueren a la vez, ambos se creen el último y avisan los dos.
                if self.procs.get(&r.pid).is_some_and(|e| e.dead.is_some_and(|d| d.elapsed() < Duration::from_millis(500)) && (r.ppid == 0 || e.p.ppid == r.ppid)) {
                    return;
                }
                if self.conn.is_none() {
                    self.known(r, t);
                } else if self.procs.get(&r.pid).is_none_or(|e| e.dead.is_some()) {
                    return; // vivió menos que nuestro sondeo
                }
                // systemd lanza el proceso y luego lo mete en su unidad: puede no constar aún.
                let unit = procfs::unit_of(&format!("0::/{}", ebpf::cstr(&r.cg)));
                if let Some(p) = self.procs.get(&r.pid).filter(|e| e.p.unit.is_empty() && !unit.is_empty()).map(|e| e.p.clone()) {
                    self.learn(t, Proc { unit, ..p });
                }
                let comm = if self.conn.is_some() { self.procs[&r.pid].p.comm.clone() } else { r.comm() };
                let (sig, code) = (r.a & 0x7f, (r.a >> 8) & 0xff);
                let last_open = (r.a != 0 && r.b != 0).then(|| (r.text(), r.b)).filter(|(p, _)| !p.is_empty());
                self.ev(t, r.pid, Kind::Exit { comm, code, sig, last_open, known: true });
                if let Some(e) = self.procs.get_mut(&r.pid) {
                    e.dead = Some(Instant::now());
                }
            }
            ebpf::SIGNAL => {
                let from = r.b as u32;
                let kernel = r.n as i32 > 0 && r.n != 0x80;
                // Ctrl-C y señales entre hilos propios no explican nada.
                if from != r.pid || kernel || matches!(r.a, 6 | 9) {
                    self.ev(t, r.pid, Kind::Signal { sig: r.a, from, from_comm: r.comm(), kernel });
                }
            }
            ebpf::OOM => {
                let comm = self.procs.get(&r.pid).map_or_else(String::new, |e| e.p.comm.clone());
                self.ev(t, r.pid, Kind::Oom { comm, by: r.b as u32 });
            }
            ebpf::SOCK => {
                const LISTEN: i32 = 10;
                let addr = r.ip();
                if r.a == 2 {
                    let comm = self.procs.get(&r.pid).map_or_else(|| r.comm(), |e| e.p.comm.clone());
                    self.ev(t, r.pid, Kind::ConnFail { port: r.dport, addr, comm, ns: r.netns });
                } else {
                    let open = r.b == LISTEN;
                    let l = Listener { port: r.sport, addr: addr.clone(), pid: r.pid, comm: self.procs.get(&r.pid).map_or_else(|| r.comm(), |e| e.p.comm.clone()), ns: r.netns };
                    // Abierta mientras se hacía el recorrido inicial: ya está contada.
                    let known = open && t <= self.scanned && self.listeners.iter().any(|x| x.same_socket(&l));
                    let gone = if known { None } else { crate::world::apply_listen(&mut self.listeners, l, open) };
                    let pid = gone.map_or(r.pid, |l| l.pid);
                    self.ev(t, pid, Kind::Listen { port: r.sport, addr, open, ns: r.netns });
                }
            }
            ebpf::ERR => {
                let call = call_name(r.b);
                let arg = if call == "bind" && r.dport != 0 { format!(":{}", r.dport) } else if r.dev() != 0 {
                    // Escritura fallida: la ruta del disco afectado.
                    self.mounts.iter().find(|m| m.dev == r.dev()).map_or_else(String::new, |m| m.path.clone())
                } else { r.text() };
                self.ev(t, r.pid, Kind::Err { errno: r.a, call, comm: r.comm(), count: r.n, arg, ns: r.netns });
            }
            _ => {}
        }
    }

    fn tick(&mut self, rates: &mut Rates, dt: i64, round: u64, rx: &Receiver<Event>) {
        let now = now_ms();
        let slow = round.is_multiple_of(5);
        let mut out: procfs::Out = vec![("tick".into(), dt)];
        procfs::system(rates, dt, &mut out);
        self.mounts = procfs::mounts();
        procfs::fs_usage(&self.mounts, &mut out);
        let mut alive = HashSet::new();
        let mut fresh = vec![];
        for pid in procfs::pids() {
            let Some(st) = procfs::stat(pid).filter(|s| !s.kthread) else { continue };
            alive.insert(pid);
            procfs::process(pid, &st, rates, dt, &mut out);
            match self.procs.get(&pid) {
                Some(e) if e.dead.is_none() && (self.live() || e.p.comm == st.comm) => {}
                _ => fresh.push((pid, st)),
            }
            // Descriptores: solo si van camino del límite.
            if let Some(n) = procfs::fds(pid) {
                let max = self.procs.get(&pid).map_or(0, |e| e.fd_max);
                if max > 0 && n * 2 > max {
                    out.push((format!("p.{pid}.fds"), n));
                    out.push((format!("p.{pid}.fdmax"), max));
                }
            }
        }
        rates.turn();
        self.w.sample(now, &out);
        // Lo que murió antes del recorrido ya está en el anillo: vaciarlo primero.
        self.drain(rx);
        for (pid, st) in fresh {
            if self.procs.get(&pid).is_none_or(|e| e.dead.is_some() || (!self.live() && e.p.comm != st.comm)) {
                let p = procfs::read_proc(pid, &st);
                let t = if !self.live() { p.start.clamp(now - 2 * dt, now) } else { now };
                self.learn(t, p);
            }
        }
        let lost: Vec<(u32, String)> = self.procs.iter().filter(|(k, e)| e.dead.is_none() && !alive.contains(k) && e.p.start < now).map(|(k, e)| (*k, e.p.comm.clone())).collect();
        for (pid, comm) in lost {
            self.ev(now, pid, Kind::Exit { comm, code: 0, sig: 0, last_open: None, known: false });
            if let Some(e) = self.procs.get_mut(&pid) {
                e.dead = Some(Instant::now());
            }
        }
        // Se conservan un rato: un hijo puede necesitar a su padre ya muerto.
        self.procs.retain(|_, e| e.dead.is_none_or(|d| d.elapsed() < Duration::from_secs(120)));

        if self.probes.is_some() {
            self.report_writes(now, false);
        } else {
            self.poll_io(now, false);
            if slow {
                self.poll_listeners(now);
            }
        }
        if slow {
            let u = crate::util::local_users();
            if u != self.users {
                self.ev(now, 0, Kind::Users { names: u.clone() });
                self.users = u;
            }
            let l = procfs::links();
            for (k, up) in &l {
                if self.links.get(k).is_some_and(|o| o != up) {
                    self.ev(now, 0, Kind::Link { iface: k.clone(), up: *up });
                }
            }
            self.links = l;
        }
        if slow {
            let mut c = self.fsw.recheck();
            if !self.fsw.has_author() {
                c.extend(self.fsw.rescan());
            }
            self.file_changes(c);
            if self.fsw.full_up && !std::mem::replace(&mut self.told_full, true) {
                let msg = "demasiados archivos que vigilar: se dejan de seguir los que hace más que no se usan".into();
                self.ev(now, 0, Kind::Log { src: "blackbox".into(), prio: 4, msg });
            }
        }
        let d = self.probes.as_ref().map_or(0, Probes::dropped);
        if d > self.dropped {
            self.ev(now, 0, Kind::Dropped { n: d - self.dropped });
            self.dropped = d;
        }
    }

    fn report_writes(&mut self, now: i64, last: bool) {
        let Some(all) = self.probes.as_ref().map(Probes::writes) else { return };
        let mut keep = HashMap::new();
        for (k, v) in all {
            let (b0, c0) = self.written.get(&k).copied().filter(|p| p.0 <= v.bytes && p.1 <= v.creates).unwrap_or((0, 0));
            let (b, c) = (v.bytes - b0, v.creates - c0);
            let dead = self.procs.get(&k.pid).is_none_or(|e| e.dead.is_some());
            // Muchos procesos cortos (cp, dd…) también llenan un disco: al morir se cuenta lo que quede.
            let min = if dead || last { WRITE_MIN / 16 } else { WRITE_MIN };
            if k.pid != self.me && (b >= min || c >= CREATE_MIN) {
                let mount = self.mounts.iter().find(|m| m.dev == k.dev).map_or_else(String::new, |m| m.path.clone());
                let file = procfs::biggest_open(k.pid, k.dev).unwrap_or_default();
                self.ev(now, k.pid, Kind::Write { mount, bytes: b, creates: c as u32, comm: ebpf::cstr(&v.comm), file });
                keep.insert(k, (v.bytes, v.creates));
            } else {
                keep.insert(k, (b0, c0));
            }
            if dead {
                if let Some(p) = &mut self.probes {
                    p.forget_write(&k);
                }
                keep.remove(&k);
            }
        }
        self.written = keep;
    }

    /// Sin sondas solo se sabe cuánto escribe cada proceso, no en qué disco.
    fn poll_io(&mut self, now: i64, baseline: bool) {
        let mut cur = HashMap::new();
        for pid in procfs::pids() {
            let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/io")) else { continue };
            let Some(v) = s.lines().find_map(|l| l.strip_prefix("write_bytes: ")?.parse::<u64>().ok()) else { continue };
            let old = self.io_prev.get(&pid).copied().unwrap_or(if baseline { v } else { 0 });
            if pid != self.me && v >= old + WRITE_MIN {
                let (file, mount) = self.mounts.iter().find_map(|m| Some((procfs::biggest_open(pid, m.dev)?, m.path.clone()))).unwrap_or_default();
                let comm = self.procs.get(&pid).map_or_else(String::new, |e| e.p.comm.clone());
                self.ev(now, pid, Kind::Write { mount, bytes: v - old, creates: 0, comm, file });
                cur.insert(pid, v);
            } else {
                cur.insert(pid, old.min(v));
            }
        }
        self.io_prev = cur;
    }

    fn poll_listeners(&mut self, now: i64) {
        // Un socket heredado puede cambiar de dueño aparente: aquí no cuenta el PID.
        let has = |v: &[Listener], l: &Listener| v.iter().any(|x| (x.port, x.ns, &x.addr) == (l.port, l.ns, &l.addr));
        let mut new = procfs::listeners();
        new.sort_by(|a, b| (a.port, a.ns, &a.addr, a.pid).cmp(&(b.port, b.ns, &b.addr, b.pid)));
        new.dedup_by(|a, b| (a.port, a.ns, &a.addr) == (b.port, b.ns, &b.addr));
        let old = std::mem::take(&mut self.listeners);
        for l in new.iter().filter(|l| !has(&old, l)) {
            self.ev(now, l.pid, Kind::Listen { port: l.port, addr: l.addr.clone(), open: true, ns: l.ns });
        }
        for l in old.iter().filter(|l| !has(&new, l)) {
            self.ev(now, l.pid, Kind::Listen { port: l.port, addr: l.addr.clone(), open: false, ns: l.ns });
        }
        self.listeners = new;
    }
}

#[cfg(target_arch = "x86_64")]
fn call_name(nr: i32) -> String {
    match nr {
        1 | 18 | 20 | 296 | 328 => "write", 2 | 257 | 437 => "open", 49 => "bind", 59 => "exec", 56 | 57 | 435 => "fork",
        285 => "fallocate", 326 => "copy", 40 => "sendfile", 43 | 288 => "accept", 41 => "socket", 9 => "mmap", 12 => "brk",
        83 | 258 => "mkdir", 74 | 75 => "fsync", 82 | 264 | 316 => "rename", 0 | 17 => "read", 254 => "inotify", 22 | 293 => "pipe",
        n => return format!("syscall {n}"),
    }.into()
}
#[cfg(target_arch = "aarch64")]
fn call_name(nr: i32) -> String {
    match nr {
        64 | 66 | 68 | 70 | 287 => "write", 56 | 437 => "open", 200 => "bind", 221 => "exec", 220 | 435 => "fork",
        47 => "fallocate", 285 => "copy", 71 => "sendfile", 202 | 242 => "accept", 198 => "socket", 222 => "mmap", 214 => "brk",
        34 => "mkdir", 82 | 83 => "fsync", 38 | 276 => "rename", 63 | 67 => "read", 27 => "inotify", 59 => "pipe",
        n => return format!("syscall {n}"),
    }.into()
}
