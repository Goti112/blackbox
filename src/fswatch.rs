//! Cambios en configuración, binarios y scripts: qué cambió y quién lo hizo.
//!
//! Con fanotify se sabe el PID autor. Si el kernel o el sistema de archivos no lo
//! permiten, se compara periódicamente contra la referencia (sin autor).
use crate::model::FileOp;
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::RawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const MAX_TEXT: u64 = 64 << 10;
const MAX_DIRS: usize = 4096;

pub struct Change { pub path: String, pub op: FileOp, pub pid: u32, pub diff: String,
    /// Cuándo, según el propio sistema de archivos.
    pub t: i64 }

#[derive(Clone, PartialEq)]
struct Base { mode: u32, uid: u32, gid: u32, size: u64, mtime: (i64, i64), ino: u64, text: Option<String> }

pub struct Watcher {
    fd: Option<RawFd>,
    pub why_poll: String,
    dirs: HashMap<Vec<u8>, PathBuf>, // handle → ruta
    /// Con el identificador del directorio marcado: la marca es suya, no de la ruta.
    watched: HashMap<PathBuf, Option<Vec<u8>>>,
    /// Directorios donde interesa todo. En el resto, solo `files`.
    full: Vec<PathBuf>,
    files: HashMap<PathBuf, u64>, // → último uso, para saber cuál soltar
    seq: u64,
    max: usize,
    /// Se ha dejado de vigilar algo por falta de hueco.
    pub full_up: bool,
    base: HashMap<PathBuf, Base>,
}

const MASK: u64 = libc::FAN_CLOSE_WRITE | libc::FAN_CREATE | libc::FAN_DELETE | libc::FAN_MOVED_FROM | libc::FAN_MOVED_TO | libc::FAN_ATTRIB | libc::FAN_ONDIR | libc::FAN_EVENT_ON_CHILD;

fn noise(p: &Path) -> bool {
    let Some(n) = p.file_name().and_then(|n| n.to_str()) else { return true };
    n.ends_with('~') || n.starts_with(".#") || n.starts_with(".git") || n == "4913"
        || [".swp", ".swx", ".swo", ".tmp", ".dpkg-new", ".dpkg-tmp", ".dpkg-old", ".lock", ".pid", ".log"].iter().any(|s| n.ends_with(s))
        || matches!(n, "ld.so.cache" | "mtab" | "adjtime" | ".pwd.lock")
}

impl Watcher {
    pub fn new(roots: &[PathBuf]) -> Watcher {
        let flags = libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK | libc::FAN_REPORT_DFID_NAME | libc::FAN_UNLIMITED_MARKS;
        let fd = unsafe { libc::fanotify_init(flags, libc::O_RDONLY as u32) };
        let mut w = Watcher {
            fd: (fd >= 0).then_some(fd),
            why_poll: if fd < 0 { io::Error::last_os_error().to_string() } else { String::new() },
            dirs: HashMap::new(), watched: HashMap::new(), full: roots.to_vec(), files: HashMap::new(), base: HashMap::new(),
            seq: 0, max: MAX_DIRS, full_up: false,
        };
        for r in roots {
            w.add_tree(r, 0);
        }
        w
    }

    pub fn has_author(&self) -> bool { self.fd.is_some() }
    pub fn count(&self) -> usize { self.watched.len() }

    fn add_tree(&mut self, dir: &Path, depth: u32) {
        if depth > 12 || !self.mark(dir) {
            return;
        }
        for e in fs::read_dir(dir).into_iter().flatten().flatten() {
            let Ok(t) = e.file_type() else { continue };
            let p = e.path();
            if t.is_dir() {
                self.add_tree(&p, depth + 1);
            } else if !noise(&p) {
                self.remember(&p);
            }
        }
    }

    /// Vigila un archivo suelto (script de cron, configuración en la línea de órdenes…).
    pub fn add_file(&mut self, p: &Path) {
        self.seq += 1;
        if let Some(used) = self.files.get_mut(p) {
            *used = self.seq;
            return;
        }
        if !p.is_absolute() || noise(p) || self.is_full(p) {
            return;
        }
        let skip = ["/proc", "/sys", "/dev", "/run", "/usr/lib", "/lib"];
        if skip.iter().any(|s| p.starts_with(s)) || !fs::metadata(p).is_ok_and(|m| m.is_file()) {
            return;
        }
        if self.files.len() >= self.max {
            self.evict();
        }
        if let Some(d) = p.parent() {
            if self.mark(d) {
                self.files.insert(p.into(), self.seq);
                self.remember(p);
            }
        }
    }

    fn is_full(&self, p: &Path) -> bool { self.full.iter().any(|r| p.starts_with(r)) }

    fn mark(&mut self, dir: &Path) -> bool {
        if self.watched.contains_key(dir) {
            return true;
        }
        if !dir.is_dir() {
            return false;
        }
        if self.watched.len() >= self.max && !self.evict() {
            self.full_up = true;
            return false;
        }
        let handle = cpath(dir).as_ref().and_then(handle_of);
        if let Some(fd) = self.fd {
            let Some(c) = cpath(dir) else { return false };
            let ok = unsafe { libc::fanotify_mark(fd, libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR, MASK, libc::AT_FDCWD, c.as_ptr()) } == 0;
            match (ok, &handle) {
                (true, Some(h)) => { self.dirs.insert(h.clone(), dir.into()); }
                _ => {
                    // Un sistema de archivos sin soporte no debe apagar el resto.
                    self.why_poll = format!("{}: {}", dir.display(), io::Error::last_os_error());
                }
            }
        }
        self.watched.insert(dir.into(), handle);
        true
    }

    /// Hace sitio: primero lo que ya no existe; si no hay, lo que hace más que no se usa.
    fn evict(&mut self) -> bool {
        let before = self.files.len();
        let mut out: Vec<PathBuf> = self.files.keys().filter(|p| !p.exists()).cloned().collect();
        if out.is_empty() && before > 0 {
            let mut v: Vec<(u64, PathBuf)> = self.files.iter().map(|(p, n)| (*n, p.clone())).collect();
            v.sort_unstable();
            v.truncate(before / 8 + 1);
            out = v.into_iter().map(|x| x.1).collect();
            self.full_up = true;
        }
        for p in &out {
            self.files.remove(p);
            self.base.remove(p);
        }
        let used: HashSet<PathBuf> = self.files.keys().filter_map(|p| p.parent().map(Path::to_path_buf)).collect();
        let idle: Vec<PathBuf> = self.watched.keys().filter(|d| !self.is_full(d) && !used.contains(*d)).cloned().collect();
        for d in &idle {
            if let (Some(fd), Some(c)) = (self.fd, cpath(d)) {
                unsafe { libc::fanotify_mark(fd, libc::FAN_MARK_REMOVE | libc::FAN_MARK_ONLYDIR, MASK, libc::AT_FDCWD, c.as_ptr()) };
            }
            if let Some(Some(h)) = self.watched.remove(d) {
                self.dirs.remove(&h);
            }
        }
        !out.is_empty() || !idle.is_empty()
    }

    /// La ruta ya no es el directorio que se marcó: ni ella ni lo que colgaba de ella.
    fn forget_tree(&mut self, dir: &Path) {
        self.watched.retain(|d, _| !d.starts_with(dir));
        self.dirs.retain(|_, d| !d.starts_with(dir));
    }

    /// Vuelve a vigilar un directorio nuevo, movido o sustituido y anota lo que pudo cambiar.
    fn renew(&mut self, dir: &Path, pid: u32, out: &mut Vec<(PathBuf, u32)>) {
        self.forget_tree(dir);
        out.extend(self.base.keys().filter(|p| p.starts_with(dir)).map(|p| (p.clone(), pid)));
        if self.is_full(dir) {
            if dir.is_dir() {
                self.add_tree_new(dir, pid, out);
            }
            return;
        }
        let loose: Vec<PathBuf> = self.files.keys().filter(|p| p.starts_with(dir)).cloned().collect();
        for p in loose {
            if p.parent().is_some_and(|d| self.mark(d)) {
                out.push((p, pid));
            }
        }
    }

    /// Un directorio puede sustituirse desde un padre que no se vigila (un despliegue
    /// que recrea /opt/app): se comprueba de vez en cuando que siguen siendo los mismos.
    pub fn recheck(&mut self) -> Vec<Change> {
        // Los de --watch siempre: pueden faltar un rato y volver.
        let mut dirs: HashSet<PathBuf> = self.watched.keys().chain(&self.full).cloned().collect();
        if self.watched.len() < self.max {
            dirs.extend(self.files.keys().filter_map(|p| p.parent().map(Path::to_path_buf)));
        }
        let mut dirs: Vec<PathBuf> = dirs.into_iter().collect();
        dirs.sort_unstable(); // los padres primero: renovarlos renueva a los hijos
        let mut touched = vec![];
        for d in dirs {
            let (there, now) = (d.is_dir(), cpath(&d).as_ref().and_then(handle_of));
            let same = match self.watched.get(&d) { Some(h) => there && *h == now, None => !there };
            if !same {
                self.renew(&d, 0, &mut touched);
            }
        }
        self.changes(touched)
    }

    fn remember(&mut self, p: &Path) {
        if let Some(b) = read_base(p) {
            self.base.insert(p.into(), b);
        }
    }

    /// Eventos pendientes, ya comparados con la referencia.
    pub fn poll(&mut self) -> Vec<Change> {
        let mut touched: Vec<(PathBuf, u32)> = vec![];
        let Some(fd) = self.fd else { return vec![] };
        let mut buf = [0u64; 4096]; // alineado a 8
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), std::mem::size_of_val(&buf)) };
            if n <= 0 {
                break;
            }
            let b = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n as usize) };
            self.parse(b, &mut touched);
        }
        self.changes(touched)
    }

    fn changes(&mut self, touched: Vec<(PathBuf, u32)>) -> Vec<Change> {
        let mut seen = HashMap::new();
        for (p, pid) in touched {
            // El último autor es el que dejó el archivo como está.
            seen.insert(p, pid);
        }
        let mut v: Vec<Change> = seen.into_iter().filter_map(|(p, pid)| self.compare(&p, pid)).collect();
        v.sort_by(|a, b| a.path.cmp(&b.path));
        v
    }

    fn parse(&mut self, mut b: &[u8], out: &mut Vec<(PathBuf, u32)>) {
        let u32_at = |b: &[u8], i: usize| b.get(i..i + 4).map(|x| u32::from_ne_bytes(x.try_into().unwrap()));
        // fanotify_event_metadata: len u32, vers u8, res u8, meta_len u16, mask u64, fd i32, pid i32
        while let Some(len) = u32_at(b, 0).map(|l| l as usize).filter(|l| *l >= 24 && *l <= b.len()) {
            let ev = &b[..len];
            b = &b[len..];
            let mask = u64::from_ne_bytes(ev[8..16].try_into().unwrap());
            let pid = u32_at(ev, 20).unwrap_or(0);
            if mask & libc::FAN_Q_OVERFLOW != 0 {
                out.extend(self.base.keys().map(|p| (p.clone(), 0))); // releer todo
                continue;
            }
            // info: tipo u8, pad u8, len u16, fsid 8, file_handle {bytes u32, tipo i32, datos}, nombre\0
            let info = &ev[24..];
            let (Some(hb), true) = (u32_at(info, 12), info.first() == Some(&2)) else { continue };
            let hend = 20 + hb as usize;
            let (Some(h), Some(name)) = (info.get(12..hend), info.get(hend..)) else { continue };
            let Some(dir) = self.dirs.get(h).cloned() else { continue };
            let name = crate::ebpf::cstr(name);
            if name.is_empty() || name == "." {
                continue;
            }
            let p = dir.join(name);
            if mask & libc::FAN_ONDIR != 0 {
                if mask & (libc::FAN_CREATE | libc::FAN_DELETE | libc::FAN_MOVED_FROM | libc::FAN_MOVED_TO) != 0 {
                    self.renew(&p, pid, out);
                }
                continue;
            }
            if !noise(&p) && (self.is_full(&p) || self.files.contains_key(&p)) {
                out.push((p, pid));
            }
        }
    }

    /// Directorio nuevo: lo que ya contenga al marcarlo no dio eventos.
    fn add_tree_new(&mut self, dir: &Path, pid: u32, out: &mut Vec<(PathBuf, u32)>) {
        if !self.mark(dir) {
            return;
        }
        for e in fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() => self.add_tree_new(&p, pid, out),
                Ok(_) if !noise(&p) => out.push((p, pid)),
                _ => {}
            }
        }
    }

    /// Modo sin autor: recorre lo vigilado buscando diferencias.
    pub fn rescan(&mut self) -> Vec<Change> {
        let mut paths: HashSet<PathBuf> = self.base.keys().cloned().collect();
        for d in self.watched.keys().cloned().collect::<Vec<_>>() {
            for e in fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                match e.file_type() {
                    Ok(t) if t.is_dir() => {
                        if self.is_full(&p) && !self.watched.contains_key(&p) {
                            let mut v = vec![];
                            self.add_tree_new(&p, 0, &mut v);
                            paths.extend(v.into_iter().map(|x| x.0));
                        }
                    }
                    Ok(_) if !noise(&p) && (self.is_full(&p) || self.files.contains_key(&p)) => { paths.insert(p); }
                    _ => {}
                }
            }
        }
        let mut v: Vec<Change> = paths
            .into_iter()
            .filter(|p| match (fs::metadata(p), self.base.get(p)) {
                (Ok(m), Some(b)) => (m.mode(), m.uid(), m.gid(), m.size(), (m.mtime(), m.mtime_nsec()), m.ino()) != (b.mode, b.uid, b.gid, b.size, b.mtime, b.ino),
                (Err(_), None) => false,
                _ => true,
            })
            .collect::<Vec<_>>()
            .into_iter()
            .filter_map(|p| self.compare(&p, 0))
            .collect();
        v.sort_by(|a, b| a.path.cmp(&b.path));
        v
    }

    fn compare(&mut self, p: &Path, pid: u32) -> Option<Change> {
        let change = |op, diff| Some(Change { path: p.to_string_lossy().into_owned(), op, pid, diff, t: changed_at(p) });
        let old = self.base.get(p).cloned();
        let new = read_base(p);
        match (old, new) {
            (None, None) => None,
            (Some(o), None) => {
                self.base.remove(p);
                change(FileOp::Delete, o.text.map_or_else(String::new, |t| diff(&t, "")))
            }
            (None, Some(n)) => {
                let d = n.text.as_deref().map_or_else(String::new, |t| diff("", t));
                self.base.insert(p.into(), n);
                change(FileOp::Create, d)
            }
            (Some(o), Some(n)) => {
                self.base.insert(p.into(), n.clone());
                let mut meta = vec![];
                if o.mode != n.mode {
                    meta.push(format!("modo {:04o} → {:04o}", o.mode & 0o7777, n.mode & 0o7777));
                }
                if (o.uid, o.gid) != (n.uid, n.gid) {
                    meta.push(format!("dueño {}:{} → {}:{}", o.uid, o.gid, n.uid, n.gid));
                }
                let same = match (&o.text, &n.text) {
                    (Some(a), Some(b)) => a == b,
                    _ => o.size == n.size && o.mtime == n.mtime && o.ino == n.ino,
                };
                if same {
                    return if meta.is_empty() { None } else { change(FileOp::Attr, meta.join(", ")) };
                }
                if let (Some(a), Some(b)) = (&o.text, &n.text) {
                    meta.push(diff(a, b));
                } else {
                    meta.push(format!("{} → {} bytes", o.size, n.size));
                }
                change(FileOp::Write, meta.join("\n"))
            }
        }
    }
}

/// `ctime` del archivo o, si ya no está, de su directorio.
fn changed_at(p: &Path) -> i64 {
    let now = crate::util::now_ms();
    fs::metadata(p).or_else(|_| fs::metadata(p.parent().unwrap_or(p)))
        .map(|m| m.ctime() * 1000 + m.ctime_nsec() / 1_000_000)
        .ok()
        .filter(|t| (now - 15_000..=now).contains(t))
        .unwrap_or(now)
}

impl Drop for Watcher {
    fn drop(&mut self) {
        if let Some(fd) = self.fd {
            unsafe { libc::close(fd) };
        }
    }
}

fn cpath(p: &Path) -> Option<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(p.as_os_str().as_bytes()).ok()
}

/// `struct file_handle` completo (longitud, tipo y datos): igual que en los eventos.
fn handle_of(c: &CString) -> Option<Vec<u8>> {
    let mut h = [0u32; 2 + 32];
    h[0] = 128;
    let mut mnt: libc::c_int = 0;
    let r = unsafe { libc::syscall(libc::SYS_name_to_handle_at, libc::AT_FDCWD, c.as_ptr(), h.as_mut_ptr(), &mut mnt, 0) };
    if r != 0 {
        return None;
    }
    let b = unsafe { std::slice::from_raw_parts(h.as_ptr().cast::<u8>(), 8 + h[0] as usize) };
    Some(b.to_vec())
}

fn read_base(p: &Path) -> Option<Base> {
    let m = fs::metadata(p).ok().filter(|m| m.is_file())?;
    // Lo que no puede leer cualquiera se considera privado: consta que cambió, no el qué.
    let text = (m.size() <= MAX_TEXT && m.mode() & 0o004 != 0 && !crate::redact::private_file(p))
        .then(|| fs::read(p).ok())
        .flatten()
        .filter(|b| !b.contains(&0))
        .and_then(|b| String::from_utf8(b).ok());
    Some(Base { mode: m.mode(), uid: m.uid(), gid: m.gid(), size: m.size(), mtime: (m.mtime(), m.mtime_nsec()), ino: m.ino(), text })
}

/// Diff mínimo de líneas, con secretos tapados y longitud acotada.
fn diff(a: &str, b: &str) -> String {
    let (ra, rb) = (crate::redact::text(a), crate::redact::text(b));
    let (a, b): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    let pre = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suf = a[pre..].iter().rev().zip(b[pre..].iter().rev()).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[pre..a.len() - suf], &b[pre..b.len() - suf]);
    let (ra, rb) = (&ra[pre..], &rb[pre..]); // se compara el original y se graba lo tapado
    let mut out: Vec<String> = vec![];
    let mut push = |c: char, l: &str| {
        if out.len() < 40 {
            out.push(format!("{c}{}", crate::util::clip(l, 200)));
        } else if out.len() == 40 {
            out.push("…".into());
        }
    };
    if a.len() * b.len() > 250_000 {
        ra[..a.len()].iter().for_each(|l| push('-', l));
        rb[..b.len()].iter().for_each(|l| push('+', l));
        return out.join("\n");
    }
    let mut lcs = vec![vec![0u32; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i][j] = if a[i] == b[j] { lcs[i + 1][j + 1] + 1 } else { lcs[i + 1][j].max(lcs[i][j + 1]) };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            (i, j) = (i + 1, j + 1);
        } else if i < a.len() && (j == b.len() || lcs[i + 1][j] >= lcs[i][j + 1]) {
            push('-', &ra[i]);
            i += 1;
        } else {
            push('+', &rb[j]);
            j += 1;
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn diffs() {
        assert_eq!(diff("a\nb\nc", "a\nX\nc"), "-b\n+X");
        assert_eq!(diff("", "password=1"), "+password= ***");
        assert_eq!(diff("a\nb\nc\nd", "b\nc\nz\nd"), "-a\n+z");
        assert!(diff("", &"x\n".repeat(500)).lines().count() == 41);
    }

    /// Un despliegue lento: el directorio falta durante varias comprobaciones.
    #[test]
    fn raiz_que_falta_un_rato() {
        let d = std::env::temp_dir().join(format!("bbx-raiz-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("a.conf"), "v1").unwrap();
        let mut w = Watcher::new(std::slice::from_ref(&d));
        w.fd = None;
        fs::remove_dir_all(&d).unwrap();
        assert_eq!(w.recheck()[0].op, FileOp::Delete);
        assert!(w.recheck().is_empty());
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("a.conf"), "v2").unwrap();
        assert_eq!(w.recheck()[0].op, FileOp::Create);
        fs::write(d.join("a.conf"), "v3, ya vigilado").unwrap();
        assert_eq!(w.rescan()[0].op, FileOp::Write);
        fs::remove_dir_all(&d).unwrap();
    }

    fn escenario(poll: bool) {
        let d = std::env::temp_dir().join(format!("bbx-fsw-{poll}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("sub")).unwrap();
        fs::write(d.join("a.conf"), "port 80\n").unwrap();
        fs::write(d.join("priv"), "x").unwrap();
        fs::set_permissions(d.join("priv"), fs::Permissions::from_mode(0o600)).unwrap();
        let mut w = Watcher::new(std::slice::from_ref(&d));
        if poll {
            w.fd = None;
        } else if !w.has_author() {
            eprintln!("sin fanotify: {}", w.why_poll);
            return;
        }
        let go = |w: &mut Watcher| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            let v = if poll { w.rescan() } else { w.poll() };
            v.into_iter().map(|c| (c.path.rsplit('/').next().unwrap().to_string(), c.op, c.diff, c.pid)).collect::<Vec<_>>()
        };
        assert!(go(&mut w).is_empty());
        fs::write(d.join("a.conf"), "port 80\n").unwrap();
        assert!(go(&mut w).is_empty(), "mismo contenido: no es un cambio");
        // Como hacen los editores: archivo temporal y rename encima.
        fs::write(d.join("a.tmp"), "port 81\n").unwrap();
        fs::rename(d.join("a.tmp"), d.join("a.conf")).unwrap();
        let v = go(&mut w);
        assert_eq!((v.len(), &v[0].1, v[0].2.as_str()), (1, &FileOp::Write, "-port 80\n+port 81"));
        assert_eq!(v[0].3, if poll { 0 } else { std::process::id() });
        fs::set_permissions(d.join("a.conf"), fs::Permissions::from_mode(0o600)).unwrap();
        let v = go(&mut w);
        assert_eq!((&v[0].1, v[0].2.as_str()), (&FileOp::Attr, "modo 0644 → 0600"));
        fs::write(d.join("priv"), "secreto").unwrap();
        assert_eq!(go(&mut w)[0].2, "1 → 7 bytes", "contenido privado, no se guarda");
        fs::create_dir(d.join("nuevo")).unwrap();
        fs::write(d.join("nuevo/n.conf"), "hola").unwrap();
        assert_eq!(go(&mut w)[0].1, FileOp::Create);
        fs::write(d.join("nuevo/n.conf"), "adios").unwrap();
        assert_eq!(go(&mut w)[0].1, FileOp::Write);
        // Un despliegue: el directorio entero se cambia por otro con el mismo nombre.
        for (x, t) in [("app", "v1"), ("app.new", "v2")] {
            fs::create_dir_all(d.join(x).join("conf.d")).unwrap();
            fs::write(d.join(x).join("conf.d/x.conf"), t).unwrap();
        }
        go(&mut w);
        fs::rename(d.join("app"), d.join("app.old")).unwrap();
        fs::rename(d.join("app.new"), d.join("app")).unwrap();
        go(&mut w);
        fs::write(d.join("app.old/conf.d/x.conf"), "viejo").unwrap();
        assert!(w.poll_or(poll).iter().all(|c| !c.path.contains("/app/")), "lo del viejo no es de la ruta viva");
        fs::write(d.join("app/conf.d/x.conf"), "v3").unwrap();
        let v = w.poll_or(poll);
        assert!(v.len() == 1 && v[0].path.ends_with("/app/conf.d/x.conf") && v[0].diff == "-v2\n+v3", "{}", v.len());
        fs::remove_file(d.join("a.conf")).unwrap();
        assert_eq!(go(&mut w)[0].1, FileOp::Delete);
        fs::remove_dir_all(d).unwrap();
    }
    impl Watcher {
        fn poll_or(&mut self, poll: bool) -> Vec<Change> {
            std::thread::sleep(std::time::Duration::from_millis(20));
            if poll { self.rescan() } else { self.poll() }
        }
    }

    /// Archivos sueltos: su directorio se sustituye desde un padre sin vigilar, y el
    /// cupo se agota con trabajos de usar y tirar.
    #[test]
    fn archivos_sueltos() {
        let d = std::env::temp_dir().join(format!("bbx-sueltos-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let put = |p: &str, t: &str| { let p = d.join(p); fs::create_dir_all(p.parent().unwrap()).unwrap(); fs::write(&p, t).unwrap(); p };
        let mut w = Watcher::new(&[]);
        let app = put("app/app.py", "v1");
        w.add_file(&app);
        assert!(w.recheck().is_empty());
        put("nuevo/app.py", "v2");
        fs::rename(d.join("app"), d.join("viejo")).unwrap();
        assert!(w.recheck().iter().any(|c| c.op == FileOp::Delete));
        fs::rename(d.join("nuevo"), d.join("app")).unwrap();
        assert!(w.recheck().iter().any(|c| c.op == FileOp::Create && c.diff == "+v2"));
        assert!(w.recheck().is_empty());
        w.max = 16;
        for i in 0..100 {
            let p = put(&format!("job{i}/run.sh"), "x");
            w.add_file(&p);
            fs::remove_dir_all(p.parent().unwrap()).unwrap();
        }
        assert!(!w.full_up && w.files.len() <= 16 && w.watched.len() <= 16, "{} {}", w.files.len(), w.watched.len());
        assert!(w.files.contains_key(&app), "lo que existe no se suelta por lo que ya no está");
        for i in 0..40 {
            w.add_file(&put(&format!("vivo{i}/run.sh"), "x"));
        }
        assert!(w.full_up && w.files.contains_key(&d.join("vivo39/run.sh")) && w.files.len() <= 16);
        drop(w);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn con_fanotify() { escenario(false) }
    #[test]
    fn por_sondeo() { escenario(true) }
}
