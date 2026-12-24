//! Base de datos temporal en un directorio.
//!
//! * `NNNNNNNN.wal`: segmento abierto. Tramas `[len][crc][tipo][datos]`.
//! * `NNNNNNNN.seg`: segmento cerrado e inmutable. Métricas en columnas (delta de
//!   delta en el tiempo, delta en el valor, varint) y eventos en bloques, todo
//!   comprimido con LZ4 y con CRC. Un índice al final permite leer solo lo pedido.
//! * `ballast`: espacio reservado que se suelta si el disco se llena, para poder
//!   seguir grabando justo cuando más falta hace.
//!
//! El cierre escribe `.tmp`, hace fsync, renombra y solo entonces borra el WAL:
//! un corte en cualquier punto deja el WAL, el segmento o ambos, nunca ninguno.
use crate::model::{Event, GONE};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"BBXSEG01";
const MAX_FRAME: usize = 16 << 20;
const MAX_BLOCK: usize = 256 << 20;
const EVENT_BLOCK: usize = 256 << 10;
/// Con el disco lleno se sacrifica lo viejo para grabar lo de ahora, pero poco a
/// poco (otro proceso puede comerse cada hueco) y nunca las últimas horas.
const KEEP_MS: i64 = 2 * 3_600_000;
const MAX_DROP: u32 = 2;
const DROP_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

pub type Series = BTreeMap<String, Vec<(i64, i64)>>;

#[derive(Default, Debug)]
pub struct Data {
    /// Ordenados. Incluye los previos a `t0` de los segmentos leídos.
    pub events: Vec<Event>,
    pub series: Series,
    /// Bloques ilegibles que se han saltado.
    pub corrupt: usize,
}

impl Data {
    /// Valor vigente en `t`.
    pub fn at(&self, name: &str, t: i64) -> Option<i64> {
        let s = self.series.get(name)?;
        let i = s.partition_point(|p| p.0 <= t);
        (i > 0).then(|| s[i - 1].1).filter(|v| *v != GONE)
    }
}

// ───────────────────────────── codificación ─────────────────────────────

fn put_var(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}
fn get_var(b: &mut &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..70).step_by(7) {
        let (&x, rest) = b.split_first()?;
        *b = rest;
        if shift == 63 && x > 1 {
            return None;
        }
        v |= ((x & 0x7f) as u64) << shift;
        if x & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}
fn zig(v: i64) -> u64 { ((v << 1) ^ (v >> 63)) as u64 }
fn zag(v: u64) -> i64 { (v >> 1) as i64 ^ -((v & 1) as i64) }

fn encode_series(pts: &[(i64, i64)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pts.len() * 3 + 8);
    put_var(&mut out, pts.len() as u64);
    let (mut t, mut dt, mut v) = (0i64, 0i64, 0i64);
    for &(pt, _) in pts {
        let d = pt.wrapping_sub(t);
        put_var(&mut out, zig(d.wrapping_sub(dt)));
        (t, dt) = (pt, d);
    }
    for &(_, pv) in pts {
        put_var(&mut out, zig(pv.wrapping_sub(v)));
        v = pv;
    }
    out
}
fn decode_series(mut b: &[u8]) -> Option<Vec<(i64, i64)>> {
    let n = get_var(&mut b)? as usize;
    if n > b.len() {
        return None; // cada punto ocupa al menos dos bytes
    }
    let mut out = Vec::with_capacity(n);
    let (mut t, mut dt, mut v) = (0i64, 0i64, 0i64);
    for _ in 0..n {
        dt = dt.wrapping_add(zag(get_var(&mut b)?));
        t = t.wrapping_add(dt);
        out.push((t, 0));
    }
    for p in &mut out {
        v = v.wrapping_add(zag(get_var(&mut b)?));
        p.1 = v;
    }
    Some(out)
}

// ───────────────────────────── segmentos ─────────────────────────────

#[derive(Serialize, Deserialize, Clone)]
struct Block { off: u64, len: u32, raw: u32, crc: u32, t0: i64, t1: i64 }

#[derive(Serialize, Deserialize)]
struct Footer { t0: i64, t1: i64, events: Vec<Block>, series: BTreeMap<String, Block> }

fn write_segment(path: &Path, data: &mut Data) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    let mut off = MAGIC.len() as u64;
    f.write_all(MAGIC)?;
    let mut put = |raw: &[u8], t0, t1| -> io::Result<Block> {
        let z = lz4_flex::block::compress(raw);
        f.write_all(&z)?;
        let b = Block { off, len: z.len() as u32, raw: raw.len() as u32, crc: crc32fast::hash(&z), t0, t1 };
        off += z.len() as u64;
        Ok(b)
    };
    data.events.sort_by_key(|e| e.t);
    let mut foot = Footer { t0: i64::MAX, t1: i64::MIN, events: vec![], series: BTreeMap::new() };
    let (mut buf, mut bt0) = (Vec::new(), 0);
    for (i, e) in data.events.iter().enumerate() {
        if buf.is_empty() {
            bt0 = e.t;
        }
        serde_json::to_writer(&mut buf, e)?;
        buf.push(b'\n');
        if buf.len() >= EVENT_BLOCK || i + 1 == data.events.len() {
            foot.events.push(put(&buf, bt0, e.t)?);
            buf.clear();
        }
        foot.t0 = foot.t0.min(e.t);
        foot.t1 = foot.t1.max(e.t);
    }
    for (name, pts) in &data.series {
        let (Some(a), Some(z)) = (pts.first(), pts.last()) else { continue };
        foot.series.insert(name.clone(), put(&encode_series(pts), a.0, z.0)?);
        foot.t0 = foot.t0.min(a.0);
        foot.t1 = foot.t1.max(z.0);
    }
    let raw = serde_json::to_vec(&foot)?;
    let z = lz4_flex::block::compress(&raw);
    f.write_all(&z)?;
    f.write_all(&(z.len() as u32).to_le_bytes())?;
    f.write_all(&(raw.len() as u32).to_le_bytes())?;
    f.write_all(&crc32fast::hash(&z).to_le_bytes())?;
    f.write_all(MAGIC)?;
    f.sync_all()
}

fn bad(m: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, m.to_string()) }

fn read_block(f: &File, b: &Block, size: u64) -> io::Result<Vec<u8>> {
    if b.raw as usize > MAX_BLOCK || b.off.saturating_add(b.len as u64) > size {
        return Err(bad("bloque fuera de rango"));
    }
    let mut z = vec![0; b.len as usize];
    f.read_exact_at(&mut z, b.off)?;
    if crc32fast::hash(&z) != b.crc {
        return Err(bad("CRC de bloque"));
    }
    lz4_flex::block::decompress(&z, b.raw as usize).map_err(|_| bad("LZ4"))
}

fn read_footer(f: &File) -> io::Result<(Footer, u64)> {
    let size = f.metadata()?.len();
    let mut tail = [0u8; 20];
    f.read_exact_at(&mut tail, size.checked_sub(20).ok_or_else(|| bad("segmento corto"))?)?;
    if &tail[12..] != MAGIC {
        return Err(bad("segmento incompleto"));
    }
    let n = |i: usize| u32::from_le_bytes(tail[i..i + 4].try_into().unwrap());
    let off = (size - 20).checked_sub(n(0) as u64).ok_or_else(|| bad("índice"))?;
    let b = Block { off, len: n(0), raw: n(4), crc: n(8), t0: 0, t1: 0 };
    Ok((serde_json::from_slice(&read_block(f, &b, size)?)?, size))
}

fn load_segment(path: &Path, t0: i64, t1: i64, want: &dyn Fn(&str) -> bool, out: &mut Data) -> io::Result<()> {
    let f = File::open(path)?;
    let (foot, size) = read_footer(&f)?;
    if foot.t1 < t0 || foot.t0 > t1 {
        return Ok(());
    }
    for b in foot.events.iter().filter(|b| b.t0 <= t1) {
        match read_block(&f, b, size) {
            Ok(raw) => {
                for line in raw.split(|c| *c == b'\n').filter(|l| !l.is_empty()) {
                    match serde_json::from_slice::<Event>(line) {
                        Ok(e) if e.t <= t1 => out.events.push(e),
                        Ok(_) => {}
                        Err(_) => out.corrupt += 1,
                    }
                }
            }
            Err(_) => out.corrupt += 1,
        }
    }
    for (name, b) in foot.series.iter().filter(|(n, b)| b.t0 <= t1 && want(n)) {
        match read_block(&f, b, size).ok().and_then(|r| decode_series(&r)) {
            Some(pts) => out.series.entry(name.clone()).or_default().extend(pts.into_iter().filter(|p| p.0 <= t1)),
            None => out.corrupt += 1,
        }
    }
    Ok(())
}

// ───────────────────────────── WAL ─────────────────────────────

const F_EVENT: u8 = 1;
const F_NAME: u8 = 2;
const F_SAMPLE: u8 = 3;

/// Lee tramas hasta la primera rota (un corte de luz deja la última a medias).
/// Devuelve la longitud válida.
fn load_wal(path: &Path, t1: i64, want: &dyn Fn(&str) -> bool, out: &mut Data) -> io::Result<u64> {
    let mut b = Vec::new();
    File::open(path)?.read_to_end(&mut b)?;
    let mut names: HashMap<u64, Option<String>> = HashMap::new();
    let mut i = 0;
    while let Some(h) = b.get(i..i + 9) {
        let len = u32::from_le_bytes(h[..4].try_into().unwrap()) as usize;
        if len > MAX_FRAME {
            break;
        }
        let Some(body) = b.get(i + 8..i + 9 + len) else { break };
        if crc32fast::hash(body).to_le_bytes() != h[4..8] {
            break;
        }
        let mut d = &body[1..];
        match body[0] {
            F_EVENT => match serde_json::from_slice::<Event>(d) {
                Ok(e) if e.t <= t1 => out.events.push(e),
                Ok(_) => {}
                Err(_) => out.corrupt += 1,
            },
            F_NAME => {
                if let Some(id) = get_var(&mut d) {
                    let n = String::from_utf8_lossy(d).into_owned();
                    names.insert(id, want(&n).then_some(n));
                }
            }
            F_SAMPLE => {
                let t = get_var(&mut d).map_or(i64::MAX, zag);
                if t <= t1 {
                    while let (Some(id), Some(v)) = (get_var(&mut d), get_var(&mut d)) {
                        if let Some(Some(n)) = names.get(&id) {
                            match out.series.get_mut(n) {
                                Some(s) => s.push((t, zag(v))),
                                None => { out.series.insert(n.clone(), vec![(t, zag(v))]); }
                            }
                        }
                    }
                }
            }
            _ => out.corrupt += 1,
        }
        i += 9 + len;
    }
    Ok(i as u64)
}

fn list(dir: &Path) -> io::Result<BTreeMap<u64, (bool, bool)>> {
    let mut m: BTreeMap<u64, (bool, bool)> = BTreeMap::new();
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        let Some(n) = p.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse().ok()) else { continue };
        match p.extension().and_then(|s| s.to_str()) {
            Some("seg") => m.entry(n).or_default().0 = true,
            Some("wal") => m.entry(n).or_default().1 = true,
            _ => {}
        }
    }
    Ok(m)
}
fn seg_path(dir: &Path, n: u64) -> PathBuf { dir.join(format!("{n:08}.seg")) }
fn wal_path(dir: &Path, n: u64) -> PathBuf { dir.join(format!("{n:08}.wal")) }

/// Lee lo grabado que cubra `[t0, t1]`. Es seguro mientras se está grabando.
pub fn load(dir: &Path, t0: i64, t1: i64, want: &(dyn Fn(&str) -> bool + Sync)) -> io::Result<Data> {
    let all: Vec<(u64, bool)> = list(dir)?.into_iter().map(|(n, (seg, _))| (n, seg)).collect();
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get()).min(8);
    let mut out = Data::default();
    std::thread::scope(|sc| {
        let parts: Vec<_> = all.chunks(all.len().div_ceil(cpus).max(1)).map(|c| {
            sc.spawn(move || {
                let mut out = Data::default();
                for &(n, seg) in c {
                    // Entre listar y abrir, el WAL puede haberse convertido en segmento.
                    let mut done = seg && try_seg(dir, n, t0, t1, want, &mut out);
                    if !done {
                        done = load_wal(&wal_path(dir, n), t1, want, &mut out).is_ok();
                    }
                    if !done && !seg {
                        try_seg(dir, n, t0, t1, want, &mut out);
                    }
                }
                out
            })
        }).collect();
        for p in parts {
            let d = p.join().unwrap_or_else(|_| Data { corrupt: 1, ..Default::default() });
            out.events.extend(d.events);
            out.corrupt += d.corrupt;
            for (k, v) in d.series {
                match out.series.get_mut(&k) {
                    Some(s) => s.extend(v),
                    None => { out.series.insert(k, v); }
                }
            }
        }
    });
    out.events.sort_by_key(|e| e.t);
    for s in out.series.values_mut() {
        if !s.is_sorted_by_key(|p| p.0) {
            s.sort_by_key(|p| p.0);
        }
    }
    for e in &out.events {
        if let crate::model::Kind::Users { names } = &e.k {
            crate::util::learn_users(names);
        }
    }
    // Al volver a arrancar no vale lo último que se vio antes: ese disco puede ya
    // no estar montado y ese PID ser otro.
    for t in out.events.iter().filter(|e| matches!(e.k, crate::model::Kind::Start { .. })).map(|e| e.t) {
        for s in out.series.values_mut() {
            let i = s.partition_point(|p| p.0 < t);
            if i > 0 && s[i - 1].1 != GONE && s.get(i).is_none_or(|p| p.0 != t) {
                s.insert(i, (t, GONE));
            }
        }
    }
    Ok(out)
}

/// `false` si hay que probar con el WAL.
fn try_seg(dir: &Path, n: u64, t0: i64, t1: i64, want: &dyn Fn(&str) -> bool, out: &mut Data) -> bool {
    match load_segment(&seg_path(dir, n), t0, t1, want, out) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(_) => {
            out.corrupt += 1;
            false
        }
    }
}

/// Primer y último instante de un segmento.
fn range(dir: &Path, n: u64, wal: bool) -> io::Result<Option<(i64, i64)>> {
    match File::open(seg_path(dir, n)).and_then(|f| read_footer(&f)) {
        Ok((f, _)) => Ok((f.t0 <= f.t1).then_some((f.t0, f.t1))),
        Err(_) if wal => {
            let mut d = Data::default();
            let _ = load_wal(&wal_path(dir, n), i64::MAX, &|s| s == "tick", &mut d);
            let ts = d.events.iter().map(|e| e.t).chain(d.series.values().flatten().map(|p| p.0));
            Ok(ts.clone().min().zip(ts.max()))
        }
        Err(e) => Err(e),
    }
}

/// Desde dónde leer para saber cómo estaba la máquina en `t`. Incluye el segmento
/// anterior: uno recién abierto aún no tiene medidas, y pudo dejar de grabarse antes.
pub fn state_from(dir: &Path, t: i64) -> io::Result<i64> {
    let last = list(dir)?.into_iter().filter_map(|(n, (_, wal))| range(dir, n, wal).ok().flatten()).filter(|r| r.0 <= t).map(|r| r.1.min(t)).max();
    Ok(last.unwrap_or(t) - 70_000)
}

#[derive(Debug, Default)]
pub struct Info { pub t0: Option<i64>, pub t1: Option<i64>, pub bytes: u64, pub segments: usize, pub bad: usize }

pub fn info(dir: &Path) -> io::Result<Info> {
    let mut i = Info::default();
    for (n, (seg, wal)) in list(dir)? {
        i.segments += 1;
        let p = if seg { seg_path(dir, n) } else { wal_path(dir, n) };
        i.bytes += fs::metadata(&p).map_or(0, |m| m.len());
        let r = range(dir, n, wal);
        i.bad += usize::from(r.is_err());
        if let Ok(Some((a, b))) = r {
            i.t0 = Some(i.t0.map_or(a, |x| x.min(a)));
            i.t1 = Some(i.t1.map_or(b, |x| x.max(b)));
        }
    }
    Ok(i)
}

// ───────────────────────────── escritura ─────────────────────────────

pub struct Limits { pub max_bytes: u64, pub max_age_ms: i64, pub seg_ms: i64, pub seg_bytes: u64, pub ballast: u64 }

impl Default for Limits {
    fn default() -> Self {
        Limits { max_bytes: 1 << 30, max_age_ms: 14 * 86_400_000, seg_ms: 600_000, seg_bytes: 8 << 20, ballast: 16 << 20 }
    }
}

pub struct Writer {
    dir: PathBuf,
    _lock: File,
    lim: Limits,
    n: u64,
    wal: File,
    good: u64,
    opened: i64,
    ids: HashMap<String, u64>,
    last: HashMap<u64, i64>,
    next_id: u64,
    buf: Vec<u8>,
    synced: std::time::Instant,
    dropped: Option<std::time::Instant>,
    /// Tramas perdidas por no haber manera de escribir.
    pub lost: u64,
}

impl Writer {
    pub fn open(dir: &Path, lim: Limits, now: i64) -> io::Result<Writer> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let lock = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(dir.join("lock"))?;
        use std::os::fd::AsRawFd;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, "ya hay otro blackbox grabando en este directorio"));
        }
        for e in fs::read_dir(dir)?.flatten() {
            if e.path().extension().is_some_and(|x| x == "tmp") {
                let _ = fs::remove_file(e.path());
            }
        }
        // Lo que quedara abierto de una ejecución anterior (o de un corte de luz).
        let mut n = 0;
        for (k, (seg, wal)) in list(dir)? {
            n = k + 1;
            if wal {
                reseal(dir, k, seg)?;
            }
        }
        let wal = new_wal(dir, n)?;
        let w = Writer {
            dir: dir.into(), _lock: lock, lim, n, wal, good: 0, opened: now, ids: HashMap::new(),
            last: HashMap::new(), next_id: 0, buf: vec![], synced: std::time::Instant::now(), dropped: None, lost: 0,
        };
        w.refill_ballast();
        Ok(w)
    }

    fn frame(&mut self, kind: u8, body: &[u8]) {
        let s = self.buf.len();
        self.buf.extend((body.len() as u32).to_le_bytes());
        self.buf.extend([0; 4]);
        self.buf.push(kind);
        self.buf.extend(body);
        let crc = crc32fast::hash(&self.buf[s + 8..]);
        self.buf[s + 4..s + 8].copy_from_slice(&crc.to_le_bytes());
    }

    pub fn event(&mut self, e: &Event) {
        if let Ok(j) = serde_json::to_vec(e) {
            if j.len() < MAX_FRAME {
                self.frame(F_EVENT, &j);
            }
        }
    }

    /// Guarda solo lo que cambió. Las series ausentes se dan por terminadas.
    pub fn sample(&mut self, t: i64, values: &[(String, i64)]) {
        let mut body = Vec::new();
        put_var(&mut body, zig(t));
        let mut seen = std::collections::HashSet::with_capacity(values.len());
        for (name, v) in values {
            let id = match self.ids.get(name) {
                Some(id) => *id,
                None => {
                    let id = self.next_id;
                    self.next_id += 1;
                    self.ids.insert(name.clone(), id);
                    let mut b = Vec::new();
                    put_var(&mut b, id);
                    b.extend(name.as_bytes());
                    self.frame(F_NAME, &b);
                    id
                }
            };
            seen.insert(id);
            // `tick` se escribe siempre: es lo que distingue "sin cambios" de "sin grabar".
            if self.last.insert(id, *v) != Some(*v) || name == "tick" {
                put_var(&mut body, id);
                put_var(&mut body, zig(*v));
            }
        }
        let gone: Vec<u64> = self.last.keys().filter(|k| !seen.contains(k)).copied().collect();
        for id in &gone {
            self.last.remove(id);
            put_var(&mut body, *id);
            put_var(&mut body, zig(GONE));
        }
        if !gone.is_empty() {
            self.ids.retain(|_, id| seen.contains(id));
        }
        self.frame(F_SAMPLE, &body);
    }

    /// Vuelca al WAL. Devuelve `true` si toca abrir segmento nuevo.
    pub fn flush(&mut self, now: i64) -> bool {
        if !self.buf.is_empty() {
            let may_drop = self.dropped.is_none_or(|t| t.elapsed() >= DROP_EVERY);
            let mut dropped = 0;
            loop {
                match self.wal.write_all_at(&self.buf, self.good) {
                    Ok(()) => {
                        self.good += self.buf.len() as u64;
                        self.buf.clear();
                        break;
                    }
                    Err(e) => {
                        // Borrar solo sirve si lo que falta es sitio: con un disco
                        // averiado se perdería justo lo que explica la avería.
                        if matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) {
                            if fs::remove_file(self.dir.join("ballast")).is_ok() {
                                continue;
                            }
                            if may_drop && dropped < MAX_DROP && self.drop_oldest(now) {
                                dropped += 1;
                                self.dropped = Some(std::time::Instant::now());
                                continue;
                            }
                        }
                        let _ = self.wal.set_len(self.good); // sin tramas a medias
                        if self.buf.len() > 8 << 20 {
                            self.lost += 1;
                            self.buf.clear();
                            // Se han perdido definiciones: volver a emitirlas todas.
                            self.ids.clear();
                            self.last.clear();
                        }
                        break;
                    }
                }
            }
        }
        if self.synced.elapsed().as_secs() >= 5 {
            let _ = self.wal.sync_data();
            self.synced = std::time::Instant::now();
        }
        now - self.opened >= self.lim.seg_ms || now < self.opened || self.good >= self.lim.seg_bytes
    }

    /// Fin de un segmento. Sin índice (no se pudo cerrar), la última escritura.
    fn end_of(&self, k: u64, seg: bool, now: i64) -> i64 {
        let p = if seg { seg_path(&self.dir, k) } else { wal_path(&self.dir, k) };
        let mtime = || fs::metadata(&p).ok()?.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_millis() as i64);
        File::open(&p).and_then(|f| read_footer(&f)).map_or_else(|_| mtime().unwrap_or(now), |(f, _)| f.t1)
    }

    fn drop_oldest(&mut self, now: i64) -> bool {
        let Ok(l) = list(&self.dir) else { return false };
        let Some((k, (seg, _))) = l.iter().find(|(k, _)| **k < self.n) else { return false };
        if now - self.end_of(*k, *seg, now) < KEEP_MS {
            return false;
        }
        // Con una copia bastaría, pero puede haber quedado también el WAL.
        fs::remove_file(seg_path(&self.dir, *k)).is_ok() | fs::remove_file(wal_path(&self.dir, *k)).is_ok()
    }

    /// Cierra el segmento actual y abre otro. Si no se puede cerrar (disco lleno),
    /// el WAL se queda como está: sigue siendo legible. `false` si no se ha abierto.
    pub fn rotate(&mut self, now: i64) -> io::Result<bool> {
        if !self.buf.is_empty() {
            return Ok(false); // el disco no deja escribir; se reintentará
        }
        let wal = new_wal(&self.dir, self.n + 1)?;
        let old = self.n;
        self.n += 1;
        (self.wal, self.good, self.opened) = (wal, 0, now);
        self.ids.clear();
        self.last.clear();
        self.next_id = 0;
        if seal(&self.dir, old).is_err() {
            let _ = fs::remove_file(self.dir.join(format!("{old:08}.tmp")));
        }
        self.retain(now);
        self.refill_ballast();
        Ok(true)
    }

    fn retain(&self, now: i64) {
        let Ok(l) = list(&self.dir) else { return };
        // Lo que no se pudo cerrar en su momento: de uno en uno, para no parar la grabación.
        if let Some((k, (seg, _))) = l.iter().find(|(k, (_, wal))| **k != self.n && *wal) {
            let _ = reseal(&self.dir, *k, *seg);
        }
        let Ok(l) = list(&self.dir) else { return };
        let mut files: Vec<(u64, u64, i64)> = vec![];
        for (k, (seg, _)) in l {
            if k == self.n {
                continue;
            }
            let p = if seg { seg_path(&self.dir, k) } else { wal_path(&self.dir, k) };
            files.push((k, fs::metadata(&p).map_or(0, |m| m.len()), self.end_of(k, seg, now)));
        }
        let mut total: u64 = files.iter().map(|f| f.1).sum();
        for (k, size, end) in files {
            if total <= self.lim.max_bytes && now - end <= self.lim.max_age_ms {
                continue;
            }
            let _ = fs::remove_file(seg_path(&self.dir, k));
            let _ = fs::remove_file(wal_path(&self.dir, k));
            total -= size;
        }
    }

    /// Solo se reserva si sobra sitio: no hay que ser parte del problema.
    fn refill_ballast(&self) {
        let p = self.dir.join("ballast");
        if self.lim.ballast == 0 || p.exists() || free_bytes(&self.dir).is_none_or(|f| f < self.lim.ballast * 8) {
            return;
        }
        if let Ok(f) = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&p) {
            use std::os::fd::AsRawFd;
            if unsafe { libc::posix_fallocate(f.as_raw_fd(), 0, self.lim.ballast as i64) } != 0 {
                let _ = fs::remove_file(&p);
            }
        }
    }

    pub fn close(mut self, now: i64) {
        self.flush(now);
        let _ = self.wal.sync_all();
        let _ = seal(&self.dir, self.n);
    }
}

fn free_bytes(p: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(c.as_ptr(), &mut s) } == 0).then(|| s.f_bavail as u64 * s.f_frsize as u64)
}

fn new_wal(dir: &Path, n: u64) -> io::Result<File> {
    let f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(wal_path(dir, n))?;
    File::open(dir)?.sync_all()?;
    Ok(f)
}

/// Termina lo que quedó a medias al cerrar un segmento.
fn reseal(dir: &Path, n: u64, seg: bool) -> io::Result<()> {
    if seg && File::open(seg_path(dir, n)).and_then(|f| read_footer(&f)).is_ok() {
        return fs::remove_file(wal_path(dir, n));
    }
    if seal(dir, n).is_err() {
        let _ = fs::remove_file(dir.join(format!("{n:08}.tmp"))); // el WAL sigue siendo legible
    }
    Ok(())
}

fn seal(dir: &Path, n: u64) -> io::Result<()> {
    let mut d = Data::default();
    load_wal(&wal_path(dir, n), i64::MAX, &|_| true, &mut d)?;
    if !d.events.is_empty() || !d.series.is_empty() {
        let tmp = dir.join(format!("{n:08}.tmp"));
        write_segment(&tmp, &mut d)?;
        fs::rename(&tmp, seg_path(dir, n))?;
        File::open(dir)?.sync_all()?;
    }
    fs::remove_file(wal_path(dir, n))
}

/// ¿Hay ahora mismo alguien grabando aquí? Lo dice el cerrojo, que el kernel
/// suelta aunque el grabador muera de golpe.
pub fn recording(dir: &Path) -> bool {
    use std::os::fd::AsRawFd;
    File::open(dir.join("lock")).is_ok_and(|f| unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0)
}

/// Quita lo anterior a `t0`. En su lugar deja cómo estaba la máquina en ese momento:
/// procesos vivos, puertos y último valor de cada medida.
fn trim(d: &mut Data, t0: i64) {
    let live = d.series.get("tick").and_then(|s| s[..s.partition_point(|p| p.0 <= t0)].last()).is_some_and(|p| t0 - p.0 <= 70_000);
    // Lo que pase justo en `t0` se queda como evento: aquí se contaría dos veces.
    let state = live.then(|| {
        let procs = crate::world::World::build(d).alive(t0 - 1).map(|l| l.p.clone()).collect();
        let host = d.events.iter().rev().find_map(host_of).unwrap_or_default();
        crate::model::Kind::Snapshot { procs, listeners: crate::world::sockets_at(d, t0 - 1), host }
    });
    let mut names: BTreeMap<u32, String> = BTreeMap::new();
    for e in d.events.iter().take_while(|e| e.t < t0) {
        if let crate::model::Kind::Users { names: n } = &e.k {
            names.extend(n.iter().cloned());
        }
    }
    d.events.retain(|e| e.t >= t0);
    if !names.is_empty() {
        d.events.insert(0, Event { t: t0, pid: 0, k: crate::model::Kind::Users { names: names.into_iter().collect() } });
    }
    if let Some(k) = state {
        d.events.insert(0, Event { t: t0, pid: 0, k });
    }
    for s in d.series.values_mut() {
        let i = s.partition_point(|p| p.0 < t0);
        let before = i.checked_sub(1).map(|i| s[i].1).filter(|v| live && *v != GONE && s.get(i).is_none_or(|p| p.0 != t0));
        s.drain(..i);
        if let Some(v) = before {
            s.insert(0, (t0, v));
        }
    }
    d.series.retain(|_, s| !s.is_empty());
}

/// Máquina en la que se grabó, si este evento lo dice.
pub fn host_of(e: &Event) -> Option<String> {
    match &e.k {
        crate::model::Kind::Start { host, .. } | crate::model::Kind::Snapshot { host, .. } if !host.is_empty() => Some(host.clone()),
        _ => None,
    }
}

/// Copia a `out` lo grabado en ese periodo, y nada anterior, para analizarlo en otra máquina.
pub fn export(dir: &Path, out: &Path, t0: i64, t1: i64) -> io::Result<usize> {
    let mut d = load(dir, t0, t1, &|_| true)?;
    if !d.events.iter().any(|e| e.t >= t0) && !d.series.values().flatten().any(|p| p.0 >= t0) {
        return Ok(0);
    }
    trim(&mut d, t0);
    fs::DirBuilder::new().recursive(true).mode(0o700).create(out)?;
    if !list(out)?.is_empty() {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "el destino ya contiene una grabación"));
    }
    write_segment(&seg_path(out, 0), &mut d)?;
    Ok(d.events.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Kind;

    pub fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("bbx-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }
    fn ev(t: i64) -> Event {
        Event { t, pid: 7, k: Kind::Log { src: "x".into(), prio: 3, msg: format!("línea {t}") } }
    }
    fn lim() -> Limits { Limits { ballast: 0, seg_ms: 1000, ..Default::default() } }
    fn all(d: &Path) -> Data { load(d, i64::MIN, i64::MAX, &|_| true).unwrap() }

    /// Generador reproducible: no hace falta una dependencia para esto.
    fn rng(s: &mut u64) -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }

    #[test]
    fn codec_ida_y_vuelta() {
        let mut s = 42;
        for n in [0, 1, 2, 500] {
            let pts: Vec<_> = (0..n).map(|_| (rng(&mut s) as i64, rng(&mut s) as i64)).collect();
            assert_eq!(decode_series(&encode_series(&pts)).unwrap(), pts);
        }
        let edge = vec![(i64::MIN, i64::MAX), (i64::MAX, GONE), (0, 0)];
        assert_eq!(decode_series(&encode_series(&edge)).unwrap(), edge);
        for len in 0..200 {
            let junk: Vec<u8> = (0..len).map(|_| rng(&mut s) as u8).collect();
            let _ = decode_series(&junk); // basura: nunca panic
        }
    }

    #[test]
    fn graba_rota_y_lee() {
        let d = tmp("rota");
        let mut w = Writer::open(&d, lim(), 0).unwrap();
        for t in (0..5000).step_by(100) {
            w.event(&ev(t));
            let mut v = vec![("tick".to_string(), 1), ("a".to_string(), t / 1000)];
            if t < 2500 {
                v.push(("b".into(), 9));
            }
            w.sample(t, &v);
            if w.flush(t) {
                w.rotate(t).unwrap();
            }
        }
        let live = all(&d); // con el WAL abierto
        assert_eq!(live.events.len(), 50);
        w.close(5000);
        let x = all(&d);
        assert_eq!((x.events.len(), x.corrupt), (50, 0));
        assert_eq!(x.at("a", 3150), Some(3));
        assert_eq!(x.at("b", 2400), Some(9));
        assert_eq!(x.at("b", 2600), None, "la serie terminó");
        assert_eq!(x.at("a", -1), None);
        assert_eq!(x.series["tick"].len(), 50);
        let part = load(&d, 3000, 3500, &|n| n == "a").unwrap();
        assert!(part.series.contains_key("a") && !part.series.contains_key("b"));
        assert!(part.events.len() < 30 && part.events.iter().all(|e| e.t <= 3500));
        assert!(list(&d).unwrap().values().all(|(s, w)| *s && !*w));
        fs::remove_dir_all(d).unwrap();
    }

    /// Un corte en cualquier byte del WAL conserva todas las tramas anteriores.
    #[test]
    fn corte_de_luz_en_cualquier_byte() {
        let d = tmp("corte");
        let mut w = Writer::open(&d, lim(), 0).unwrap();
        let mut ends = vec![];
        for t in 0..20 {
            w.event(&ev(t));
            w.flush(0);
            ends.push(w.good);
        }
        let full = fs::read(wal_path(&d, 0)).unwrap();
        drop(w);
        for cut in 0..=full.len() {
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            fs::write(wal_path(&d, 0), &full[..cut]).unwrap();
            let expect = ends.iter().filter(|e| **e <= cut as u64).count();
            assert_eq!(all(&d).events.len(), expect, "lectura, corte en {cut}");
            drop(Writer::open(&d, lim(), 0).unwrap());
            assert_eq!(all(&d).events.len(), expect, "recuperación, corte en {cut}");
        }
        fs::remove_dir_all(d).unwrap();
    }

    /// Bits cambiados al azar: se detectan, nunca hay panic ni datos inventados.
    #[test]
    fn corrupcion() {
        let d = tmp("corrupto");
        let mut w = Writer::open(&d, lim(), 0).unwrap();
        for t in 0..300 {
            w.event(&ev(t));
            w.sample(t, &[("tick".into(), 1), ("a".into(), t * 3)]);
        }
        w.close(0);
        let good = fs::read(seg_path(&d, 0)).unwrap();
        let mut s = 99;
        for _ in 0..400 {
            let mut b = good.clone();
            let i = rng(&mut s) as usize % b.len();
            b[i] ^= 1 << (rng(&mut s) % 8);
            fs::write(seg_path(&d, 0), &b).unwrap();
            let x = all(&d);
            assert!(x.corrupt > 0 || x.events.len() == 300, "byte {i}");
            assert!(x.events.iter().all(|e| *e == ev(e.t)));
        }
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn sellado_interrumpido_no_duplica() {
        let d = tmp("dup");
        let mut w = Writer::open(&d, lim(), 0).unwrap();
        w.event(&ev(1));
        w.flush(0);
        let wal = fs::read(wal_path(&d, 0)).unwrap();
        w.close(0);
        fs::write(wal_path(&d, 0), wal).unwrap(); // se fue la luz antes de borrarlo
        assert_eq!(all(&d).events.len(), 1);
        drop(Writer::open(&d, lim(), 0).unwrap());
        assert_eq!(all(&d).events.len(), 1);
        fs::remove_dir_all(d).unwrap();
    }

    /// Un día de servidor movido: 5 procesos nuevos por segundo y 200 vivos.
    /// BBX_PERF=/ruta cargo test --release dia_entero -- --ignored
    #[test]
    #[ignore]
    fn dia_entero() {
        let d = PathBuf::from(std::env::var("BBX_PERF").expect("BBX_PERF"));
        let _ = fs::remove_dir_all(&d);
        let end = crate::util::now_ms();
        let t0 = end - 86_400_000;
        let mut w = Writer::open(&d, Limits { ballast: 0, ..Default::default() }, t0).unwrap();
        let mut s = 7;
        let ex = |t, pid, ppid, cmd: String| {
            let comm = cmd.split(' ').next().unwrap().rsplit('/').next().unwrap().to_string();
            Event { t, pid, k: Kind::Exec { p: crate::model::ExecInfo { ppid, comm, cmd, uid: 0, login: None, unit: "app.service".into(), start: t } } }
        };
        for p in 100..300 {
            w.event(&ex(t0, p, 1, format!("/usr/bin/servicio{p} --conf /etc/servicio{p}.conf")));
        }
        let mut pid = 1000;
        for i in 0..43_200i64 {
            let t = t0 + i * 2000;
            for k in 0..10 {
                pid = 1000 + (pid - 999) % 60_000;
                w.event(&ex(t + k * 190, pid, 100 + (rng(&mut s) % 200) as u32, format!("/usr/bin/tarea --id {}", rng(&mut s) % 1000)));
                let code = i32::from(rng(&mut s).is_multiple_of(50));
                w.event(&Event { t: t + k * 190 + 90, pid, k: Kind::Exit { comm: "tarea".into(), code, sig: 0, last_open: None, known: true } });
            }
            if i % 400 == 399 {
                let p = 100 + (i / 400 % 200) as u32;
                w.event(&Event { t: t + 1990, pid: p, k: Kind::Exit { comm: "servicio".into(), code: 1, sig: 0, last_open: None, known: true } });
                w.event(&ex(t + 1999, p, 1, format!("/usr/bin/servicio{p} --conf /etc/servicio{p}.conf")));
            }
            let mut v = vec![("tick".to_string(), 2000), ("cpu.user".into(), (rng(&mut s) % 100) as i64 * 50), ("cpu.sys".into(), 200), ("mem.total".into(), 16 << 30), ("mem.avail".into(), (8 << 30) + ((rng(&mut s) % 64) as i64 * (1 << 20))), ("fs./.total".into(), 100 << 30), ("fs./.avail".into(), (50i64 << 30) - i * 4096)];
            for p in 100..300 {
                v.push((format!("p.{p}.rss"), (50 << 20) + ((rng(&mut s) % 4) as i64) * 262_144));
                v.push((format!("p.{p}.cpu"), if rng(&mut s).is_multiple_of(10) { 50 } else { 0 }));
            }
            w.sample(t, &v);
            if w.flush(t) {
                w.rotate(t).unwrap();
            }
        }
        w.close(end);
    }

    #[test]
    fn un_reinicio_no_arrastra_valores() {
        let d = tmp("reinicio");
        for (t, k) in [(1000, "fs./datos.avail"), (9000, "cpu.user")] {
            let mut w = Writer::open(&d, Limits { ballast: 0, ..Default::default() }, t).unwrap();
            w.event(&Event { t, pid: 1, k: Kind::Start { boot: "b".into(), host: "h".into(), ebpf: true, kernel: "6".into(), version: "0".into() } });
            w.event(&Event { t, pid: 0, k: Kind::Users { names: vec![(4242, "ana".into())] } });
            w.sample(t + 10, &[(k.to_string(), 5)]);
            w.close(t + 20);
        }
        let x = load(&d, 0, 20_000, &|_| true).unwrap();
        assert_eq!((x.corrupt, crate::util::user_name(4242).as_str()), (0, "ana"));
        assert_eq!((x.at("fs./datos.avail", 2000), x.at("fs./datos.avail", 9500), x.at("cpu.user", 9500)), (Some(5), None, Some(5)));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn retencion_y_exclusion() {
        let d = tmp("ret");
        let mut w = Writer::open(&d, Limits { max_bytes: 3000, ..lim() }, 0).unwrap();
        assert!(Writer::open(&d, lim(), 0).is_err(), "dos grabadores a la vez");
        for t in 0..60 {
            for i in 0..20 {
                w.event(&ev(t * 1000 + i));
            }
            w.flush(t * 1000);
            w.rotate(t * 1000).unwrap();
        }
        let i = info(&d).unwrap();
        assert!(i.bytes <= 4000 && i.segments > 2, "{i:?}");
        assert_eq!(i.t1, Some(59_019), "se borra lo viejo, no lo nuevo");
        let e = tmp("exp");
        assert!(export(&d, &e, 59_000, 60_000).unwrap() >= 20);
        assert!(export(&d, &e, 59_000, 60_000).is_err());
        let x = all(&e);
        assert!(x.events.iter().all(|e| e.t >= 59_000), "nada anterior a lo pedido");
        fs::remove_dir_all(d).unwrap();
        fs::remove_dir_all(e).unwrap();
    }

    #[test]
    fn exportar_conserva_el_estado() {
        let (d, o) = (tmp("estado"), tmp("estado-exp"));
        let mut w = Writer::open(&d, lim(), 0).unwrap();
        let p = |pid| crate::model::Proc { pid, comm: "app".into(), cmd: format!("app {pid}"), ..Default::default() };
        w.event(&Event { t: 0, pid: 0, k: Kind::Snapshot { procs: vec![p(5), p(6)], listeners: vec![], host: "srv".into() } });
        w.event(&Event { t: 10, pid: 0, k: Kind::Users { names: vec![(4343, "eva".into())] } });
        w.event(&Event { t: 20, pid: 6, k: Kind::Exit { comm: "app".into(), code: 0, sig: 0, last_open: None, known: true } });
        w.event(&Event { t: 30, pid: 0, k: Kind::Log { src: "x".into(), prio: 3, msg: "anterior".into() } });
        w.sample(40, &[("tick".into(), 1), ("a".into(), 7)]);
        w.sample(2000, &[("tick".into(), 1), ("a".into(), 7)]);
        w.close(2000);
        export(&d, &o, 1000, 3000).unwrap();
        let x = all(&o);
        assert!(!format!("{:?}", x.events).contains("anterior"));
        assert_eq!((x.at("a", 1500), x.events.iter().find_map(host_of)), (Some(7), Some("srv".into())));
        let live: Vec<u32> = crate::world::World::build(&x).alive(1500).map(|l| l.p.pid).collect();
        assert_eq!(live, [5]);
        // Un instante posterior a lo último grabado: se llega al último estado.
        let at = |t| { let x = load(&d, state_from(&d, t).unwrap(), t, &|_| true).unwrap(); x.at("a", t) };
        assert_eq!((at(5000), at(900_000)), (Some(7), Some(7)));
        fs::remove_dir_all(d).unwrap();
        fs::remove_dir_all(o).unwrap();
    }

    #[test]
    fn exportar_cuenta_bien_los_puertos() {
        let (d, o) = (tmp("puertos"), tmp("puertos-exp"));
        let mut w = Writer::open(&d, lim(), 0).unwrap();
        let mut l = |t, port, open| w.event(&Event { t, pid: 5, k: Kind::Listen { port, addr: "::".into(), open, ns: 1 } });
        l(10, 80, true);
        l(20, 80, true);
        l(1000, 90, true);
        l(1500, 80, false);
        l(1600, 90, false);
        w.sample(900, &[("tick".into(), 1)]);
        w.sample(2000, &[("tick".into(), 1)]);
        w.close(2000);
        export(&d, &o, 1000, 3000).unwrap();
        let ports = |d: &Path| crate::world::listeners_at(&all(d), 1700).iter().map(|l| l.port).collect::<Vec<_>>();
        assert_eq!((ports(&d), ports(&o)), (vec![80], vec![80]));
        fs::remove_dir_all(d).unwrap();
        fs::remove_dir_all(o).unwrap();
    }

    /// Un fallo al escribir no puede llevarse por delante la grabación.
    #[test]
    fn errores_de_escritura() {
        let d = tmp("errores");
        let mut w = Writer::open(&d, lim(), 0).unwrap();
        for t in 0..8 {
            w.event(&ev(t * 1000));
            w.flush(t * 1000);
            assert!(w.rotate(t * 1000).unwrap());
        }
        let segs = |d: &Path| list(d).unwrap().values().filter(|x| x.0).count();
        let day = 86_400_000;
        assert_eq!(segs(&d), 8);
        w.wal = File::open(wal_path(&d, w.n)).unwrap(); // solo lectura: falla, pero no por espacio
        w.event(&ev(9000));
        w.flush(day);
        assert_eq!(segs(&d), 8, "sin falta de sitio no se borra nada");
        assert!(!w.rotate(day).unwrap(), "con datos pendientes no hay segmento nuevo");
        w.wal = OpenOptions::new().write(true).open("/dev/full").unwrap();
        w.flush(9000);
        assert_eq!(segs(&d), 8, "lo reciente se conserva");
        w.flush(day);
        assert_eq!(segs(&d), 6, "disco lleno: se sueltan los más viejos, con tope");
        w.flush(day);
        assert_eq!(segs(&d), 6, "y no en cada intento");
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn un_wal_sin_cerrar_no_frena_la_retencion() {
        let d = tmp("sinsellar");
        let now = crate::util::now_ms();
        let mut w = Writer::open(&d, Limits { max_age_ms: 10_000, ..lim() }, now).unwrap();
        for t in [now - 60_000, now - 50_000, now] {
            w.event(&ev(t));
            w.flush(t);
            w.rotate(now - 60_000).unwrap();
        }
        // El más antiguo, como si no se hubiera podido cerrar (y aún no se pudiera).
        fs::remove_file(seg_path(&d, 0)).unwrap();
        fs::write(wal_path(&d, 0), b"").unwrap();
        fs::create_dir(d.join("00000000.tmp")).unwrap();
        w.retain(now);
        assert!(!seg_path(&d, 1).exists() && seg_path(&d, 2).exists());
        fs::remove_dir_all(d).unwrap();
    }
}
