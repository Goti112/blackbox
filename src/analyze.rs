//! De los hechos a la causa.
//!
//! 1. Se localiza el síntoma: qué murió o empezó a fallar, y cuándo.
//! 2. Cada regla propone una causa con su puntuación y sus pruebas.
//! 3. La causa se sigue hacia atrás: quién llenó el disco, quién lanzó ese
//!    proceso, quién cambió ese cron.
//!
//! La puntuación depende de lo directa que sea la prueba (el kernel devolvió
//! ENOSPC a este proceso), no de que dos cosas pasaran cerca en el tiempo.
use crate::model::*;
use crate::store::Data;
use crate::tr;
use crate::util::*;
use crate::world::{listeners_at, Life, World};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Step { pub t: i64, pub text: String }

#[derive(Clone, Copy, Debug, Serialize, PartialEq, PartialOrd)]
#[serde(rename_all = "lowercase")]
pub enum Confidence { Low, Medium, High }

#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    /// Identificador estable: `disk_full`, `oom`, `killed`…
    pub cause: &'static str,
    pub score: f32,
    pub title: String,
    /// Proceso, archivo o destino responsable.
    pub culprit: String,
    pub steps: Vec<Step>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Symptom {
    pub t: i64,
    pub pid: u32,
    pub name: String,
    pub text: String,
    pub kind: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub symptom: Option<Symptom>,
    pub confidence: Option<Confidence>,
    pub best: Option<Finding>,
    pub others: Vec<Finding>,
    pub context: Vec<String>,
    pub notes: Vec<String>,
}

/// Una avería dentro de un informe, con todo por lo que se la puede buscar: allí no
/// está el motor para hacerlo.
#[derive(Debug, Serialize)]
pub struct Saved {
    #[serde(flatten)]
    pub report: Report,
    pub names: Vec<String>,
}

pub struct Ctx<'a> { pub d: &'a Data, pub w: World }

const MIN: i64 = 60_000;
const DAY: i64 = 86_400_000;
const SHELLS: [&str; 6] = ["sh", "bash", "dash", "zsh", "fish", "ksh"];
const INTERP: [&str; 16] = ["sh", "bash", "dash", "zsh", "python", "python3", "node", "ruby", "perl", "php", "java", "env", "deno", "bun", "uv", "nohup"];
/// Fronteras: por encima está la infraestructura, no el trabajo.
const BOUNDARY: [&str; 18] = ["systemd", "init", "cron", "crond", "sshd", "sshd-session", "login", "tmux: server", "tmux", "screen", "containerd-shim", "containerd-shim-runc-v2", "conmon", "supervisord", "runsvdir", "atd", "anacron", "sudo"];

/// Métricas que necesita el análisis; el resto no se lee.
pub fn wants(n: &str) -> bool {
    n == "tick" || n.starts_with("fs.") || n.starts_with("mem.") || n.starts_with("swap.") || n.starts_with("cpu.")
        || n.starts_with("psi.") || (n.starts_with("p.") && !n.ends_with(".threads")) || n.starts_with("files.") || n == "load"
}

fn base(p: &str) -> &str { p.trim_end_matches('/').rsplit('/').next().unwrap_or(p) }
fn stem(p: &str) -> &str {
    let b = base(p);
    b.split_once('.').map_or(b, |(a, _)| if a.is_empty() { b } else { a })
}
fn is_interp(a: &str) -> bool {
    let b = base(a).trim_start_matches('-');
    INTERP.contains(&b) || b.starts_with("python3.")
}

/// Nombre que reconocería una persona: `backup.sh`, no `bash`.
/// En un contenedor, el del contenedor: es el que se escribe en `docker logs`.
pub fn label(p: &Proc) -> String {
    p.unit.strip_prefix("docker:").map_or_else(|| program(p), String::from)
}

pub fn program(p: &Proc) -> String {
    // systemd no llegó a ejecutar el programa: el proceso aún es su lanzador.
    if p.cmd.contains("systemd-executor") && p.unit.ends_with(".service") {
        return unit_stem(&p.unit).to_string();
    }
    let a: Vec<&str> = p.cmd.split(' ').filter(|x| !x.is_empty()).collect();
    if a.first().is_some_and(|x| base(x) == "sudo") {
        if let Some(x) = a[1..].iter().find(|x| !x.starts_with('-') && !x.contains('=')) {
            return base(x).to_string();
        }
    }
    if a.first().is_some_and(|x| is_interp(x)) {
        // python3 -c '…' no tiene más nombre que el del intérprete.
        if a.get(1).is_some_and(|x| matches!(*x, "-c" | "-e")) && !base(a[0]).ends_with("sh") {
            return base(a[0]).to_string();
        }
        if a.get(1).is_some_and(|x| *x == "-c") {
            // sh -c 'orden larga': la primera palabra que diga algo.
            return a[2..].iter().find(|x| x.len() > 2 && !x.contains('=') && !x.starts_with('-') && !is_interp(x) && !matches!(**x, "exec" | "cd" | "test" | "command" | "&&"))
                .map_or_else(|| p.comm.clone(), |x| base(x.trim_matches(|c| c == '"' || c == '\'' || c == ';')).to_string());
        }
        if let Some(s) = a[1..].iter().find(|x| !x.starts_with('-') && !is_interp(x) && !x.contains('=')) {
            return base(s).to_string();
        }
    }
    // El kernel corta los nombres a 15 letras.
    if p.comm.len() == 15 {
        if let Some(b) = a.first().map(|x| base(x)).filter(|b| b.starts_with(&p.comm)) {
            return b.to_string();
        }
    }
    p.comm.clone()
}

/// El programa que prepara un contenedor, ya dentro de él: aún no es lo que se pidió.
fn launcher(p: &Proc) -> bool {
    p.unit.starts_with("docker:") && (p.cmd.starts_with("runc init") || p.cmd.contains("/exe init") || p.comm.starts_with("runc") || p.comm == "crun")
}

fn unit_stem(u: &str) -> &str { u.trim_end_matches(".service") }

/// Cuánto se parece el proceso a lo que pide el usuario: 0 nada, 3 exacto.
fn matches(p: &Proc, target: &str) -> u8 {
    let t = target.trim_end_matches(".service").to_ascii_lowercase();
    let eq = |x: &str| { let x = x.to_ascii_lowercase(); x == t || stem(&x) == t };
    if p.pid.to_string() == t || (!p.unit.is_empty() && (eq(unit_stem(&p.unit)) || eq(p.unit.trim_start_matches("docker:")))) {
        return 3;
    }
    let first = p.cmd.split(' ').next().unwrap_or("");
    if eq(&p.comm) || eq(&label(p)) || (!is_interp(first) && eq(base(first).trim_end_matches(':'))) {
        return 3;
    }
    if t.len() >= 3 && (p.comm.to_ascii_lowercase().contains(&t) || label(p).to_ascii_lowercase().contains(&t) || p.unit.to_ascii_lowercase().contains(&t)) {
        return 2;
    }
    // Un contenedor que no llegó a arrancar solo existe en la orden que lo pidió.
    let run = matches!(p.comm.as_str(), "docker" | "podman") && [format!("--name {t} "), format!("--name={t} "), format!("start {t} ")].iter().any(|x| format!("{} ", p.cmd.to_ascii_lowercase()).contains(x));
    u8::from(run)
}

/// `needle` aparece en `hay` como palabra, no dentro de otra.
fn mentions(hay: &str, needle: &str) -> bool {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '-');
    needle.len() >= 3 && hay.match_indices(needle).any(|(i, _)| {
        !word(hay[..i].chars().next_back()) && !word(hay[i + needle.len()..].chars().next())
    })
}

fn errno_name(e: i32) -> &'static str {
    match e { 1 => "EPERM", 2 => "ENOENT", 5 => "EIO", 11 => "EAGAIN", 12 => "ENOMEM", 13 => "EACCES", 23 => "ENFILE", 24 => "EMFILE", 28 => "ENOSPC", 30 => "EROFS", 98 => "EADDRINUSE", 122 => "EDQUOT", _ => "error" }
}

fn who(user: Option<u32>) -> String { user.map_or_else(String::new, |u| tr!(" por {}", " by {}", user_name(u))) }

fn file_text(e: &Event) -> String {
    let Kind::File { path, op, by, user, diff } = &e.k else { return String::new() };
    let what = match op {
        FileOp::Write => tr!("modificado", "modified"),
        FileOp::Create => tr!("creado", "created"),
        FileOp::Delete => tr!("borrado", "deleted"),
        FileOp::Rename => tr!("renombrado", "renamed"),
        FileOp::Attr => tr!("cambio de permisos", "permissions changed"),
    };
    let mut s = format!("{path} {what}{}", who(*user));
    if !by.is_empty() {
        s += &format!(" ({})", clip(by, 90));
    }
    for l in diff.lines().take(6) {
        s += &format!("\n    {l}");
    }
    s
}

impl<'a> Ctx<'a> {
    pub fn new(d: &'a Data) -> Ctx<'a> { Ctx { d, w: World::build(d) } }

    fn events(&self, a: i64, b: i64) -> &'a [Event] {
        let e = &self.d.events;
        let i = e.partition_point(|e| e.t < a);
        let j = e.partition_point(|e| e.t <= b);
        &e[i.min(j)..j]
    }

    /// ¿Cuelga directamente de la unidad? En cron.service, los trabajos no: cuelgan
    /// de cron y no tienen nada que ver entre sí.
    fn top_in_unit(&self, l: &Life) -> bool {
        l.p.ppid <= 1 || self.w.get(l.p.ppid, l.p.start).is_none_or(|p| p.p.unit != l.p.unit)
    }

    /// PID, descendientes y compañeros de unidad: el error puede sufrirlo un worker.
    /// Solo los que seguían vivos poco antes de `t`. Compartir unidad no basta: cron,
    /// supervisord o un ejecutor de CI meten en la suya programas independientes.
    fn family(&self, l: &Life, t: i64) -> HashSet<u32> {
        let near = |x: &&Life| x.p.start <= t && x.end.is_none_or(|e| e >= l.p.start.max(t - 10 * MIN));
        let mut set = HashSet::from([l.p.pid]);
        let mut above = vec![];
        if l.p.unit.ends_with(".service") {
            let root = self.job_of(l, t).unwrap_or(l);
            if !std::ptr::eq(root, l) {
                // Un worker: su proceso principal, los intermedios y los que son como él.
                for x in self.w.ancestors(l.p.ppid, l.p.start) {
                    above.push(x.p.pid);
                    if x.p.pid == root.p.pid {
                        break;
                    }
                }
                let me = program(&l.p);
                set.extend(self.w.in_unit(&l.p.unit).filter(near).filter(|x| x.p.ppid == l.p.ppid && program(&x.p) == me).map(|x| x.p.pid));
            } else if self.top_in_unit(l) {
                set.extend(self.w.in_unit(&l.p.unit).filter(near).filter(|x| self.job_of(x, t).is_some_and(|r| self.top_in_unit(r))).map(|x| x.p.pid));
            }
        }
        let mut todo: Vec<u32> = set.iter().copied().collect();
        while let Some(p) = todo.pop() {
            for x in self.w.children(p).filter(near) {
                if p > 1 && set.insert(x.p.pid) {
                    todo.push(x.p.pid);
                }
            }
        }
        set.extend(above);
        set.remove(&1);
        set.remove(&0);
        set
    }

    fn names(&self, l: &Life) -> Vec<String> {
        let mut v = vec![stem(&label(&l.p)).to_string(), l.p.comm.clone()];
        if l.p.unit.ends_with(".service") {
            v.push(unit_stem(&l.p.unit).to_string());
        } else if let Some(c) = l.p.unit.strip_prefix("docker:") {
            v.push(c.to_string());
        }
        v.retain(|n| n.len() >= 3 && !is_interp(n));
        v.sort();
        v.dedup();
        v
    }

    fn logs_of(&self, l: &Life, fam: &HashSet<u32>, a: i64, b: i64) -> Vec<&'a Event> {
        let names = self.names(l);
        self.events(a, b).iter().filter(|e| match &e.k {
            Kind::Log { src, msg, .. } => {
                fam.contains(&e.pid) && e.pid != 0
                    || (!l.p.unit.is_empty() && *src == l.p.unit && (e.pid <= 1 || self.w.get(e.pid, e.t).is_none()))
                    || (src.starts_with('/') && names.iter().any(|n| mentions(src, n)))
                    || (matches!(src.as_str(), "kernel" | "systemd") || src.starts_with("/var/log/")) && names.iter().any(|n| mentions(msg, n))
            }
            _ => false,
        }).collect()
    }

    // ───────────── orígenes ─────────────

    /// El trabajo completo al que pertenece un proceso: del `dd` al `backup.sh`.
    fn job(&self, pid: u32, t: i64) -> Option<&Life> { self.job_of(self.w.get(pid, t)?, t) }

    fn job_of<'b>(&'b self, first: &'b Life, t: i64) -> Option<&'b Life> {
        // El padre, como era en vida del hijo: después bash puede haber hecho exec de otra cosa.
        let t = first.end.map_or(t, |e| t.min(e - 1)).max(first.p.start);
        let mut chain = vec![first];
        chain.extend(self.w.ancestors(first.p.ppid, t));
        let mut best = first;
        for l in &chain[1..] {
            let login_shell = SHELLS.contains(&l.p.comm.trim_start_matches('-')) && !l.p.cmd.split(' ').skip(1).any(|a| a == "-c" || !a.starts_with('-'));
            let leaves = first.p.unit.starts_with("docker:") && l.p.unit != first.p.unit;
            if leaves || BOUNDARY.contains(&l.p.comm.as_str()) || login_shell || l.p.comm == "blackbox" {
                break;
            }
            // Un `sh -c` de cron no añade nada al script que lanza.
            let wrapper = SHELLS.contains(&l.p.comm.as_str()) && l.p.cmd.contains(" -c ") && !SHELLS.contains(&best.p.comm.as_str()) && label(&l.p) == label(&best.p);
            if !wrapper {
                best = l;
            }
        }
        Some(best)
    }

    /// Quién lanzó ese trabajo y qué cambio reciente lo explica.
    fn origin(&self, l: &Life, steps: &mut Vec<Step>) -> Option<&'a Event> {
        let chain = self.w.ancestors(l.p.pid, l.p.start.max(l.t_seen));
        let up = |names: &[&str]| chain.iter().any(|a| names.contains(&a.p.comm.as_str()));
        let user = user_name(l.p.login.unwrap_or(l.p.uid));
        let cmd = clip(&l.p.cmd, 100);
        steps.push(Step { t: l.p.start, text: if up(&["cron", "crond", "anacron"]) {
            tr!("«{cmd}» lanzado por cron (usuario {user})", "“{cmd}” started by cron (user {user})")
        } else if up(&["sshd", "sshd-session"]) {
            tr!("«{cmd}» lanzado por {user} en una sesión SSH", "“{cmd}” started by {user} over SSH")
        } else if let Some(c) = l.p.unit.strip_prefix("docker:") {
            tr!("«{cmd}» arranca en el contenedor {c}", "“{cmd}” starts in container {c}")
        } else if l.p.unit.ends_with(".service") {
            let u = &l.p.unit;
            tr!("«{cmd}» arranca (servicio {u})", "“{cmd}” starts (service {u})")
        } else {
            tr!("«{cmd}» arranca (usuario {user})", "“{cmd}” starts (user {user})")
        } });
        // Cambios en el propio script o en el cron que lo llama.
        let lab = label(&l.p);
        let own = |path: &str| l.p.cmd.split(' ').any(|a| a == path) || (base(path) == lab && !SHELLS.contains(&lab.as_str()));
        let ev = self.events(l.p.start - 7 * DAY, l.p.start + 1000).iter().rev().find(|e| match &e.k {
            Kind::File { path, op, diff, .. } => *op != FileOp::Delete && !path.contains(".wants/") && (own(path)
                || ((path.contains("cron") || path.ends_with(".timer") || path.ends_with(".service")) && (mentions(diff, &lab) || (!l.p.unit.is_empty() && stem(path) == unit_stem(&l.p.unit))))),
            _ => false,
        });
        if let Some(e) = ev {
            steps.push(Step { t: e.t, text: file_text(e) });
        }
        ev
    }

    // ───────────── disco ─────────────

    fn disk_level(&self, m: &str, t: i64) -> Option<(f64, f64)> {
        let g = |k: &str| self.d.at(&format!("fs.{m}.{k}"), t).map(|v| v as f64);
        let free = g("avail")? / g("total")?.max(1.0);
        let ifree = g("ifree").zip(g("inodes")).map_or(1.0, |(f, n)| f / n.max(1.0));
        Some((free, ifree))
    }

    fn mounts(&self) -> Vec<String> {
        self.d.series.keys().filter_map(|k| Some(k.strip_prefix("fs.")?.strip_suffix(".avail")?.to_string())).collect()
    }

    /// Montaje sin sitio cerca de `t`, y si lo agotado son los inodos.
    fn full_mount(&self, t: i64, prefer: Option<&str>) -> Option<(String, bool)> {
        let mut c: Vec<(f64, String, bool)> = self.mounts().into_iter().filter_map(|m| {
            // Pudo llenarse y vaciarse entre dos muestras: mirar alrededor.
            let (mut f, mut i) = (1.0f64, 1.0f64);
            for dt in [-10_000, -5000, -2000, 0, 2000, 4000] {
                if let Some((a, b)) = self.disk_level(&m, t + dt) {
                    (f, i) = (f.min(a), i.min(b));
                }
            }
            // ext4 se guarda hasta 16 MB que cuentan como libres y no se pueden usar.
            let avail = self.d.at(&format!("fs.{m}.avail"), t + 2000).or_else(|| self.d.at(&format!("fs.{m}.avail"), t)).unwrap_or(i64::MAX);
            let full = f < 0.01 || (f < 0.03 && avail < 20 << 20);
            (full || i < 0.005).then(|| (f.min(i), m, i < 0.005 && !full))
        }).collect();
        c.sort_by(|a, b| a.0.total_cmp(&b.0));
        if let Some(p) = prefer {
            if let Some(x) = c.iter().find(|x| x.1 == p) {
                return Some((x.1.clone(), x.2));
            }
        }
        c.into_iter().next().map(|x| (x.1, x.2))
    }

    /// Montaje en el que vive una ruta.
    fn mount_of(&self, path: &str) -> Option<String> {
        self.mounts().into_iter().filter(|m| m == "/" || path == m || path.starts_with(&format!("{m}/"))).max_by_key(String::len)
    }

    /// Quién llenó el disco: suma lo escrito desde que empezó la caída.
    fn disk_culprit(&self, m: &str, t: i64, inodes: bool, steps: &mut Vec<Step>) -> String {
        let key = format!("fs.{m}.{}", if inodes { "ifree" } else { "avail" });
        let total = self.d.at(&format!("fs.{m}.{}", if inodes { "inodes" } else { "total" }), t).unwrap_or(1).max(1);
        let Some(s) = self.d.series.get(&key) else { return String::new() };
        let i = s.partition_point(|p| p.0 <= t + 4000);
        // Momento en que se llenó.
        let mut f = i.saturating_sub(1);
        let lim = (total / if inodes { 200 } else { 100 }).max(s.get(f).map_or(0, |p| p.1 + p.1 / 5 + 1));
        while f > 0 && s[f - 1].1 < lim && s[f - 1].1 != GONE {
            f -= 1;
        }
        let full_t = s.get(f).filter(|p| p.1 < lim).map_or(t, |p| p.0).min(t);
        let mut start = (full_t, s.get(f).map_or(0, |p| p.1));
        for p in s[..f].iter().rev() {
            if p.1 == GONE || full_t - p.0 > DAY {
                break;
            }
            if p.1 > start.1 + total / 500 {
                start = *p;
            } else if start.0 - p.0 > 30 * MIN {
                break;
            }
        }
        steps.push(Step { t: full_t, text: if inodes { tr!("{m} se queda sin inodos", "{m} runs out of inodes") } else { tr!("{m} se queda sin espacio", "{m} runs out of space") } });
        struct G<'b> { n: u64, life: &'b Life, file: String, first: i64 }
        let mut by: HashMap<String, G> = HashMap::new();
        for e in self.events(start.0 - 5000, t + 4000) {
            let Kind::Write { mount, bytes, creates, file, .. } = &e.k else { continue };
            if !mount.is_empty() && mount != m {
                continue;
            }
            let Some(l) = self.job(e.pid, e.t) else { continue };
            let k = if (l.p.unit.ends_with(".service") && self.top_in_unit(l)) || l.p.unit.starts_with("docker:") { l.p.unit.clone() } else { format!("{} {}", l.p.pid, l.p.start) };
            let g = by.entry(k).or_insert(G { n: 0, life: l, file: String::new(), first: e.t });
            g.n += if inodes { *creates as u64 } else { *bytes };
            if !file.is_empty() {
                g.file.clone_from(file);
            }
        }
        let sum: u64 = by.values().map(|g| g.n).sum();
        let Some(g) = by.into_values().max_by_key(|g| g.n).filter(|g| g.n > 0 && g.n * 3 >= sum) else {
            return String::new();
        };
        let (name, file) = (label(&g.life.p), if g.file.is_empty() { String::new() } else { tr!(" en {}", " to {}", g.file) });
        let pct = g.n * 100 / sum.max(1);
        steps.push(Step { t: g.first, text: if inodes {
            tr!("{name} crea {} archivos{file} ({pct} % de los nuevos)", "{name} creates {} files{file} ({pct}% of new ones)", g.n)
        } else {
            let b = fmt_bytes(g.n as i64);
            tr!("{name} escribe {b}{file} ({pct} % de lo escrito en ese disco)", "{name} writes {b}{file} ({pct}% of writes to that disk)")
        } });
        self.origin(g.life, steps);
        if g.file.is_empty() { name } else { format!("{name} → {}", g.file) }
    }

    fn rule_disk(&self, l: &Life, fam: &HashSet<u32>, t: i64, logs: &[&Event], out: &mut Vec<Finding>) {
        let hit = self.events(t - 2 * MIN, t + 1000).iter().rev().find(|e| fam.contains(&e.pid) && matches!(e.k, Kind::Err { errno: 28 | 122, .. }));
        let said = logs.iter().find(|e| matches!(&e.k, Kind::Log { msg, .. } if { let m = msg.to_ascii_lowercase(); m.contains("no space left") || m.contains("disk full") || m.contains("enospc") || m.contains("quota exceeded") }));
        // ¿En qué disco escribe normalmente?
        let own = self.events(l.p.start, t + 4000).iter().rev().find_map(|e| match &e.k {
            Kind::Write { mount, .. } if fam.contains(&e.pid) && !mount.is_empty() => Some(mount.clone()),
            Kind::Err { errno: 28, arg, .. } if fam.contains(&e.pid) && arg.starts_with('/') => self.mount_of(arg),
            _ => None,
        });
        let mut full = self.full_mount(t, own.as_deref());
        // Si el kernel dijo en qué disco, no hay nada que deducir.
        if let Some(Kind::Err { arg, .. }) = hit.map(|e| &e.k) {
            if let Some(m) = self.mount_of(arg).filter(|_| arg.starts_with('/')) {
                if full.as_ref().is_none_or(|f| f.0 != m) {
                    let inodes = [0, 2000, -2000].iter().filter_map(|dt| self.disk_level(&m, t + dt)).any(|(_, i)| i < 0.005);
                    full = Some((m, inodes));
                }
            }
        }
        let (score, mut steps) = match (hit, said, &full) {
            (Some(e), _, _) => {
                let Kind::Err { errno, call, count, .. } = &e.k else { return };
                let n = if *count > 1 { format!(" ×{count}") } else { String::new() };
                let name = label(&l.p);
                (0.96, vec![Step { t: e.t, text: tr!("{name} no puede escribir: el kernel devuelve {} en {call}{n}", "{name} cannot write: the kernel returns {} on {call}{n}", errno_name(*errno)) }])
            }
            (None, Some(e), Some(_)) => (0.92, vec![self.log_step(e)]),
            (None, Some(e), None) => (0.7, vec![self.log_step(e)]),
            // Un disco lleno que no consta que use no es un indicio.
            (None, None, Some((m, _))) if own.as_ref() == Some(m) || matches!(m.as_str(), "/" | "/var" | "/tmp") => (0.42, vec![]),
            _ => return,
        };
        let quota = hit.is_some_and(|e| matches!(e.k, Kind::Err { errno: 122, .. }));
        match full {
            Some((m, inodes)) if !quota => {
                let culprit = self.disk_culprit(&m, t, inodes, &mut steps);
                let by = if culprit.is_empty() { String::new() } else { tr!(": lo llenó {culprit}", ": filled by {culprit}") };
                out.push(Finding {
                    cause: if inodes { "inodes_full" } else { "disk_full" },
                    score,
                    title: if inodes { tr!("{m} sin inodos{by}", "{m} out of inodes{by}") } else { tr!("disco lleno en {m}{by}", "disk full on {m}{by}") },
                    culprit: if culprit.is_empty() { m } else { culprit },
                    steps,
                });
            }
            _ => {
                let inotify = hit.is_some_and(|e| matches!(&e.k, Kind::Err { call, .. } if call == "inotify"));
                out.push(Finding {
                    cause: if quota { "quota" } else if inotify { "inotify_limit" } else { "disk_full" },
                    score: if quota || inotify { 0.9 } else { 0.62 },
                    title: if quota { tr!("cuota de disco agotada", "disk quota exceeded") }
                        else if inotify { tr!("límite de inotify agotado (fs.inotify.max_user_watches), no el disco", "inotify limit reached (fs.inotify.max_user_watches), not the disk") }
                        else { tr!("se quedó sin espacio, pero ningún disco vigilado aparece lleno", "ran out of space, but no monitored disk looks full") },
                    culprit: String::new(),
                    steps,
                });
            }
        }
    }

    // ───────────── memoria ─────────────

    fn rss(&self, pid: u32, t: i64) -> i64 { self.d.at(&format!("p.{pid}.rss"), t).unwrap_or(0) }

    fn rule_oom(&self, l: &Life, fam: &HashSet<u32>, t: i64, logs: &[&Event], out: &mut Vec<Finding>) {
        let around = self.events(t - 10_000, t + 3000);
        let oom = around.iter().find(|e| match &e.k {
            Kind::Oom { .. } => fam.contains(&e.pid),
            Kind::Log { src, msg, .. } => src == "kernel" && oom_pid(msg).is_some_and(|p| fam.contains(&p)),
            _ => false,
        });
        let Some(oom) = oom else {
            // Sin OOM killer, pero el programa se queja de que no hay memoria.
            let err = around.iter().find(|e| fam.contains(&e.pid) && matches!(e.k, Kind::Err { errno: 12, .. }));
            let said = logs.iter().find(|e| matches!(&e.k, Kind::Log { msg, .. } if { let m = msg.to_ascii_lowercase(); ["out of memory", "cannot allocate memory", "memoryerror", "outofmemoryerror", "heap out of memory", "bad_alloc"].iter().any(|x| m.contains(x)) }));
            if let Some(e) = said.copied().or(err) {
                let name = label(&l.p);
                let step = if let Kind::Err { call, .. } = &e.k { Step { t: e.t, text: tr!("el kernel niega memoria a {name} (ENOMEM en {call})", "the kernel denies memory to {name} (ENOMEM on {call})") } } else { self.log_step(e) };
                let mut steps = vec![step];
                self.growth_step(l.p.pid, t, &mut steps);
                out.push(Finding { cause: "memory_limit", score: if said.is_some() { 0.9 } else { 0.72 }, title: tr!("{name} se quedó sin memoria (límite propio, no del sistema)", "{name} ran out of memory (its own limit, not the system's)"), culprit: name, steps });
            }
            return;
        };
        let cgroup = around.iter().any(|e| matches!(&e.k, Kind::Log { src, msg, .. } if src == "kernel" && (msg.contains("CONSTRAINT_MEMCG") || msg.contains("Memory cgroup out of memory"))));
        let victim = self.w.get(oom_target(oom), oom.t).unwrap_or(l);
        // El kernel dice en su log cuánto ocupaba: más fiable que la última muestra.
        let told = around.iter().find_map(|e| match &e.k {
            Kind::Log { src, msg, .. } if src == "kernel" && msg.contains(&format!("Killed process {} ", victim.p.pid)) =>
                msg.split_once("anon-rss:")?.1.split_once("kB")?.0.parse::<i64>().ok().map(|k| k << 10),
            _ => None,
        });
        let vrss = told.unwrap_or(0).max(self.rss(victim.p.pid, oom.t));
        let mut steps = vec![Step { t: oom.t, text: {
            let (v, r) = (label(&victim.p), if vrss > 0 { fmt_bytes(vrss) } else { "?".into() });
            if cgroup { tr!("el kernel mata a {v} ({r}) por superar el límite de memoria de su cgroup", "the kernel kills {v} ({r}) for exceeding its cgroup memory limit") }
            else { tr!("el kernel mata a {v} ({r}) porque no queda memoria", "the kernel kills {v} ({r}) because memory ran out") }
        } }];
        // ¿Quién creció? La víctima no tiene por qué ser la culpable.
        // Con límite de cgroup solo cuentan los de dentro: la víctima, quien pidió la
        // memoria que ya no había y sus compañeros de unidad.
        let by = around.iter().find_map(|e| match &e.k { Kind::Oom { by, .. } if e.pid == victim.p.pid => Some(*by), _ => None }).unwrap_or(0);
        let inside = |x: &Life| x.p.pid == victim.p.pid || x.p.pid == by || (!victim.p.unit.is_empty() && x.p.unit == victim.p.unit);
        let mut use_by: Vec<(i64, i64, &Life)> = self.w.alive(oom.t - 1).filter(|x| !cgroup || inside(x)).map(|x| {
            let now = if x.p.pid == victim.p.pid { vrss } else { self.rss(x.p.pid, oom.t) };
            let before = [10 * MIN, 2 * MIN].iter().map(|d| if x.p.start > oom.t - d { 0 } else { self.rss(x.p.pid, oom.t - d) }).min().unwrap_or(0);
            (now - before, now, x)
        }).collect();
        use_by.sort_by_key(|x| std::cmp::Reverse((x.0, x.1)));
        // Muchos procesos medianos del mismo programa también cuentan.
        let mut groups: BTreeMap<String, (i64, usize)> = BTreeMap::new();
        for (g, _, x) in &use_by {
            let e = groups.entry(label(&x.p)).or_default();
            *e = (e.0 + g.max(&0), e.1 + 1);
        }
        let top = use_by.first().map(|x| x.2).unwrap_or(victim);
        let top = groups.iter().max_by_key(|g| g.1.0).and_then(|(n, _)| use_by.iter().find(|x| label(&x.2.p) == *n)).map_or(top, |x| x.2);
        // Sin medidas de quien creció, el que más «crece» es cualquiera: no se culpa
        // a nadie que no pese de verdad en la máquina.
        let grown = groups.get(&label(&top.p)).map_or(0, |g| g.0);
        let clear = cgroup || self.d.at("mem.total", oom.t).is_none_or(|m| grown >= m / 10);
        let top = if clear { top } else { victim };
        let (name, vname) = (label(&top.p), label(&victim.p));
        let (sum, count) = groups.get(&name).copied().unwrap_or_default();
        if count > 1 {
            let s = fmt_bytes(sum);
            steps.push(Step { t: top.p.start.max(oom.t - 10 * MIN), text: tr!("{count} procesos {name} crecen {s} en total", "{count} {name} processes grow by {s} in total") });
        } else {
            self.growth_step(top.p.pid, oom.t, &mut steps);
        }
        if top.p.pid != victim.p.pid || top.p.start > oom.t - 60 * MIN {
            self.origin(top, &mut steps);
        }
        out.push(Finding {
            cause: "oom",
            score: if clear { 0.97 } else { 0.75 },
            title: if !clear {
                tr!("se agotó la memoria y el kernel mató a {vname}; no sé quién la consumió", "memory ran out and the kernel killed {vname}; I do not know who used it")
            } else if name == vname {
                if cgroup { tr!("{name} superó su límite de memoria y el kernel lo mató", "{name} exceeded its memory limit and the kernel killed it") }
                else { tr!("{name} agotó la memoria y el kernel lo mató", "{name} exhausted memory and the kernel killed it") }
            } else { tr!("{name} agotó la memoria; el kernel mató a {vname}, que no era el culpable", "{name} exhausted memory; the kernel killed {vname}, which was not to blame") },
            culprit: name,
            steps,
        });
    }

    fn growth_step(&self, pid: u32, t: i64, steps: &mut Vec<Step>) {
        let Some(s) = self.d.series.get(&format!("p.{pid}.rss")) else { return };
        let Some(l) = self.w.get(pid, t) else { return };
        let pts: Vec<_> = s.iter().filter(|p| p.0 >= l.p.start - 3000 && p.0 <= t && p.0 > t - DAY && p.1 != GONE).collect();
        let (Some(a), Some(z)) = (pts.first(), pts.last()) else { return };
        if z.1 > a.1 + (32 << 20) {
            // Desde dónde empieza a subir de verdad.
            let from = pts.iter().rev().find(|p| p.1 <= a.1 + (z.1 - a.1) / 20).unwrap_or(a);
            let (n, x, y, d) = (label(&l.p), fmt_bytes(from.1), fmt_bytes(z.1), fmt_dur((z.0 - from.0).max(1000)));
            steps.push(Step { t: from.0, text: tr!("la memoria de {n} pasa de {x} a {y} en {d}", "{n} memory grows from {x} to {y} in {d}") });
        }
    }

    // ───────────── señales y caídas ─────────────

    fn rule_signal(&self, l: &Life, fam: &HashSet<u32>, t: i64, out: &mut Vec<Finding>) {
        let name = label(&l.p);
        if matches!(l.sig, 4 | 6 | 7 | 8 | 11 | 31) {
            let sig = sig_name(l.sig);
            let mut steps = vec![];
            if let Some(e) = self.events(t - 1000, t + 1500).iter().find(|e| matches!(&e.k, Kind::Log { src, msg, .. } if src == "kernel" && msg.contains(&format!("[{}]", l.p.pid)))) {
                steps.push(self.log_step(e));
            }
            // Una señal de fallo también puede mandarla otra persona.
            if !self.events(t - 2000, t + 100).iter().any(|e| e.pid == l.p.pid && matches!(&e.k, Kind::Signal { sig, from, kernel: false, .. } if *sig == l.sig && *from != e.pid)) {
                out.push(Finding { cause: "crash", score: 0.86, title: tr!("{name} se cayó solo: fallo interno del programa ({sig})", "{name} crashed on its own: internal fault ({sig})"), culprit: name, steps });
                return;
            }
        }
        let ev = self.events(t - 95_000, t + 200).iter().rev().filter(|e| e.pid == l.p.pid || (fam.contains(&e.pid) && self.w.get(l.p.ppid, t).is_some_and(|p| p.p.pid == e.pid)))
            .find(|e| matches!(&e.k, Kind::Signal { sig, kernel: false, from, .. } if !fam.contains(from) && (*sig == l.sig || (l.sig == 0 && matches!(sig, 1 | 2 | 15) && (l.code == 128 + sig || l.code == 0 || t - e.t < 10_000)))));
        if self.oomed(l) {
            return; // la señal va a nombre de quien pidió memoria en ese instante
        }
        let Some(mut e) = ev else {
            if l.known && matches!(l.sig, 9 | 15) && !self.oomed(l) {
                let sn = sig_name(l.sig);
                out.push(Finding { cause: "killed", score: 0.66, title: tr!("alguien mató a {name} con {sn}, pero no consta quién", "someone killed {name} with {sn}, but there is no record of who"), culprit: String::new(), steps: vec![] });
            }
            return;
        };
        // sudo y compañía reenvían la señal que reciben: seguirla hasta quien la originó.
        for _ in 0..3 {
            let Kind::Signal { sig: s0, from: f0, .. } = &e.k else { return };
            let relay = self.events(e.t - 1000, e.t).iter().rev().find(|x| x.pid == *f0 && matches!(&x.k, Kind::Signal { sig, from, kernel: false, .. } if sig == s0 && *from != l.p.pid && from != f0));
            match relay { Some(x) if *f0 > 1 => e = x, _ => break }
        }
        let Kind::Signal { sig, from, from_comm, .. } = &e.k else { return };
        if launcher(&l.p) && *from == l.p.ppid {
            return; // el arranque ya había fallado: su padre solo recoge los restos
        }
        let sn = sig_name(*sig);
        let mut steps = vec![Step { t: e.t, text: tr!("{from_comm} (pid {from}) envía {sn} a {name}", "{from_comm} (pid {from}) sends {sn} to {name}") }];
        // Un TERM de systemd obedece a una orden: buscarla.
        let runtime = from_comm.starts_with("containerd") || matches!(from_comm.as_str(), "dockerd" | "runc" | "crun" | "conmon" | "podman");
        if *from == 1 || from_comm == "systemd" || runtime {
            let us = unit_stem(&l.p.unit).trim_start_matches("docker:").to_string();
            let unit_ev = self.events(e.t - 5000, t + 3000).iter().find_map(|x| match &x.k {
                Kind::Unit { unit, detail, .. } if *unit == l.p.unit && (detail.contains("timeout") || detail.contains("watchdog")) => Some(detail.clone()),
                _ => None,
            });
            if let Some(d) = unit_ev {
                let wd = d.contains("watchdog");
                out.push(Finding { cause: if wd { "watchdog" } else { "timeout" }, score: 0.9,
                    title: if wd { tr!("{name} dejó de responder y systemd lo mató (watchdog)", "{name} stopped responding and systemd killed it (watchdog)") } else { tr!("{name} tardó demasiado y systemd lo mató (timeout)", "{name} took too long and systemd killed it (timeout)") },
                    culprit: name, steps });
                return;
            }
            let order = self.w.lives.iter().filter(|x| x.p.start <= e.t + 200 && x.p.start > e.t - 95_000).filter(|x| {
                let c = &x.p.cmd;
                let verb = |v: &[&str]| v.iter().any(|v| mentions(c, v));
                (matches!(x.p.comm.as_str(), "systemctl" | "service" | "docker" | "podman") && verb(&["stop", "restart", "kill", "try-restart", "isolate", "rm", "down"]) && (us.is_empty() || mentions(c, &us) || c.split(' ').any(|a| a == us) || (runtime && (mentions(c, "compose")
                    // Con el identificador en vez del nombre.
                    || (x.p.start > e.t - 15_000 && c.split(' ').any(|a| a.len() >= 12 && a.bytes().all(|b| b.is_ascii_hexdigit())))))))
                    || matches!(x.p.comm.as_str(), "reboot" | "shutdown" | "poweroff" | "halt")
                    || (x.p.comm == "systemctl" && verb(&["reboot", "poweroff", "halt"]))
            }).max_by_key(|x| x.p.start);
            if let Some(o) = order {
                let j = self.job(o.p.pid, o.p.start).unwrap_or(o);
                let (cmd, u) = (clip(&o.p.cmd, 80), user_name(o.p.login.unwrap_or(o.p.uid)));
                steps.push(Step { t: o.p.start, text: tr!("{u} ejecuta «{cmd}»", "{u} runs “{cmd}”") });
                if j.p.pid != o.p.pid {
                    self.origin(j, &mut steps);
                }
                let culprit = if j.p.pid == o.p.pid { cmd.clone() } else { label(&j.p) };
                out.push(Finding { cause: "killed", score: 0.95, title: tr!("lo paró {u} con «{cmd}»", "{u} stopped it with “{cmd}”"), culprit, steps });
                return;
            }
        }
        if runtime {
            out.push(Finding { cause: "killed", score: 0.7, title: tr!("Docker paró {name} con {sn}; no consta quién lo pidió", "Docker stopped {name} with {sn}; there is no record of who asked"), culprit: "docker".into(), steps });
            return;
        }
        let sender = self.w.get_as(*from, e.t, from_comm).and_then(|l| self.job_of(l, e.t));
        let culprit = sender.map_or_else(|| from_comm.clone(), |s| label(&s.p));
        let user = sender.map_or_else(String::new, |s| who(Some(s.p.login.unwrap_or(s.p.uid))));
        if let Some(s) = sender {
            self.origin(s, &mut steps);
        }
        out.push(Finding { cause: "killed", score: 0.95, title: tr!("lo mató {culprit}{user} con {sn}", "killed by {culprit}{user} with {sn}"), culprit, steps });
    }

    // ───────────── recursos y puertos ─────────────

    fn rule_errors(&self, l: &Life, fam: &HashSet<u32>, t: i64, logs: &[&Event], out: &mut Vec<Finding>) {
        let name = label(&l.p);
        let errs: Vec<&Event> = self.events(l.p.start.max(t - 2 * MIN), t + 500).iter().filter(|e| fam.contains(&e.pid) && matches!(e.k, Kind::Err { .. })).collect();
        let find = |f: &dyn Fn(i32, &str) -> bool| errs.iter().rev().find(|e| matches!(&e.k, Kind::Err { errno, call, .. } if f(*errno, call))).copied();
        let said = |words: &[&str]| logs.iter().rev().find(|e| matches!(&e.k, Kind::Log { msg, .. } if { let m = msg.to_ascii_lowercase(); words.iter().any(|w| m.contains(w)) })).copied();

        // Puerto ocupado
        let bind = find(&|n, c| n == 98 && c == "bind");
        let in_use = said(&["address already in use", "eaddrinuse", "port is already allocated", "address in use"]);
        if bind.is_some() || in_use.is_some() {
            let e = bind.or(in_use).unwrap();
            let port = match &e.k {
                Kind::Err { arg, .. } => arg.trim_start_matches(':').parse().ok(),
                Kind::Log { msg, .. } => port_in(msg),
                _ => None,
            }.or_else(|| in_use.and_then(|e| match &e.k { Kind::Log { msg, .. } => port_in(msg), _ => None }));
            let mut steps = vec![match port {
                Some(p) if bind.is_some() => Step { t: e.t, text: tr!("{name} intenta usar el puerto {p} y ya está ocupado", "{name} tries to use port {p}, already taken") },
                _ => self.log_step(e),
            }];
            let net = match &e.k { Kind::Err { ns, .. } => *ns, _ => 0 };
            let holder = port.and_then(|p| listeners_at(self.d, e.t).into_iter().filter(|x| x.port == p && same_net(x.ns, net) && !fam.contains(&x.pid)).min_by_key(|x| x.ns != net));
            let hl = holder.as_ref().and_then(|h| self.job(h.pid, e.t));
            let culprit = hl.map_or_else(|| holder.as_ref().map_or_else(String::new, |h| h.comm.clone()), |h| label(&h.p));
            let ps = port.map_or_else(|| "?".into(), |p: u16| p.to_string());
            if let Some(h) = hl {
                let hp = h.p.pid;
                steps.push(Step { t: h.p.start, text: tr!("{culprit} (pid {hp}) escucha en el puerto {ps}", "{culprit} (pid {hp}) listens on port {ps}") });
                self.origin(h, &mut steps);
            }
            // ¿Alguien acababa de cambiar el puerto en la configuración?
            if let Some(c) = self.events(l.p.start - DAY, l.p.start + 500).iter().rev().find(|c| matches!(&c.k, Kind::File { diff, .. } if diff.lines().any(|d| d.starts_with('+') && mentions(d, &ps))) && self.relevance(l, c, logs) > 0.5) {
                steps.push(Step { t: c.t, text: file_text(c) });
            }
            // Muchos programas prueban un puerto y pasan al siguiente: si no murió enseguida, es dudoso.
            let soon = t - e.t < 15_000;
            let by = if culprit.is_empty() { String::new() } else { tr!(": lo tiene {culprit}", ": held by {culprit}") };
            out.push(Finding { cause: "port_conflict", score: if port.is_none() { 0.8 } else if in_use.is_some() || soon { 0.95 } else { 0.35 }, title: tr!("puerto {ps} ocupado{by}", "port {ps} already in use{by}"), culprit, steps });
        }

        // Descriptores de archivo
        let emfile = find(&|n, _| n == 24 || n == 23);
        let many = said(&["too many open files", "emfile", "enfile"]);
        if let Some(e) = emfile.or(many) {
            let mut steps = vec![if emfile.is_some() { Step { t: e.t, text: tr!("{name} no puede abrir más archivos ni conexiones", "{name} cannot open more files or connections") } } else { self.log_step(e) }];
            if let Some((p, m)) = fam.iter().filter_map(|p| Some((self.d.at(&format!("p.{p}.fds"), t)?, self.d.at(&format!("p.{p}.fdmax"), t)?))).max() {
                steps.push(Step { t: e.t, text: tr!("tiene {p} descriptores abiertos de un máximo de {m}", "it has {p} open descriptors out of {m}") });
            }
            let sys = matches!(e.k, Kind::Err { errno: 23, .. });
            out.push(Finding { cause: "fd_exhaustion", score: if emfile.is_some() { 0.93 } else { 0.9 },
                title: if sys { tr!("la máquina agotó el máximo de archivos abiertos", "the machine ran out of file handles") } else { tr!("{name} agotó sus descriptores de archivo (fuga o límite bajo)", "{name} exhausted its file descriptors (leak or low limit)") },
                culprit: name.clone(), steps });
        }

        // Disco averiado o montado en solo lectura
        if let Some(e) = find(&|n, _| n == 5 || n == 30).or_else(|| said(&["read-only file system", "input/output error"])) {
            let ro = matches!(&e.k, Kind::Err { errno: 30, .. }) || matches!(&e.k, Kind::Log { msg, .. } if msg.to_ascii_lowercase().contains("read-only"));
            let mut steps = vec![if let Kind::Err { call, errno, .. } = &e.k { Step { t: e.t, text: tr!("{name} recibe {} en {call}", "{name} gets {} on {call}", errno_name(*errno)) } } else { self.log_step(e) }];
            for k in self.events(t - 60 * MIN, t + 500).iter().filter(|e| matches!(&e.k, Kind::Log { src, msg, .. } if src == "kernel" && ["I/O error", "read-only", "EXT4-fs error", "XFS (", "critical medium"].iter().any(|w| msg.contains(w)))).take(3) {
                steps.push(self.log_step(k));
            }
            out.push(Finding { cause: if ro { "read_only_fs" } else { "io_error" }, score: 0.92,
                title: if ro { tr!("el sistema de archivos está en solo lectura", "the filesystem is read-only") } else { tr!("errores de lectura/escritura en el disco", "disk I/O errors") }, culprit: String::new(), steps });
        }

        // Sin hueco para más procesos
        if let Some(e) = find(&|n, c| n == 11 && c == "fork").or_else(|| said(&["resource temporarily unavailable", "can't start new thread", "unable to create new native thread"])) {
            out.push(Finding { cause: "process_limit", score: 0.9, title: tr!("{name} no puede crear más procesos o hilos (límite alcanzado)", "{name} cannot create more processes or threads (limit reached)"), culprit: name.clone(),
                steps: vec![if matches!(e.k, Kind::Log { .. }) { self.log_step(e) } else { Step { t: e.t, text: tr!("fork devuelve EAGAIN a {name}", "fork returns EAGAIN to {name}") } }] });
        }

        if let Some(e) = said(&["certificate has expired", "certificate expired", "cert_has_expired"]) {
            out.push(Finding { cause: "cert_expired", score: 0.9, title: tr!("certificado TLS caducado", "expired TLS certificate"), culprit: String::new(), steps: vec![self.log_step(e)] });
        }

        // Docker no pudo arrancar el contenedor. No lo deja en ningún log, pero sus
        // códigos de salida están documentados.
        if matches!(l.p.comm.as_str(), "docker" | "podman") {
            if matches!(l.code, 125..=127) && [" run ", " start "].iter().any(|v| l.p.cmd.contains(v)) {
                let cmd = clip(&l.p.cmd, 100);
                out.push(Finding { cause: match l.code { 125 => "app_error", 126 => "permissions", _ => "file_missing" }, score: if l.code == 125 { 0.66 } else { 0.9 },
                    title: match l.code {
                        125 => tr!("Docker rechazó la orden y el contenedor no arrancó", "Docker rejected the command and the container did not start"),
                        126 => tr!("el contenedor no arranca: el programa que pide «{cmd}» no se puede ejecutar", "the container does not start: the program requested by “{cmd}” cannot be executed"),
                        _ => tr!("el contenedor no arranca: su imagen no contiene el programa que pide «{cmd}»", "the container does not start: its image lacks the program requested by “{cmd}”"),
                    }, culprit: cmd, steps: vec![] });
            }
            return;
        }

        // El propio lanzador del contenedor, que no encontró qué ejecutar dentro.
        if l.failed() && launcher(&l.p) {
            let name = label(&l.p);
            // Lo que ese lanzador no pudo abrir engaña. El código con que acaba la
            // orden que creó el contenedor, no.
            let order = self.w.lives.iter().rev().find(|x| matches!(x.p.comm.as_str(), "docker" | "podman") && x.p.start <= t && x.end.is_some_and(|z| z >= t - 1000 && z < t + 15_000)
                && matches!(x.code, 125..=127) && x.p.cmd.split([' ', '=']).any(|a| a == name));
            let mut steps = vec![];
            if let Some(o) = order {
                let (cmd, u, c) = (clip(&o.p.cmd, 100), user_name(o.p.login.unwrap_or(o.p.uid)), o.code);
                steps.push(Step { t: o.p.start, text: tr!("{u} ejecuta «{cmd}», que acaba con código {c}", "{u} runs “{cmd}”, which exits with code {c}") });
            }
            out.push(match order.map(|o| o.code) {
                Some(127) => Finding { cause: "file_missing", score: 0.9, title: tr!("el contenedor {name} no arranca: su imagen no contiene el programa pedido", "container {name} does not start: its image lacks the requested program"), culprit: name, steps },
                Some(126) => Finding { cause: "permissions", score: 0.9, title: tr!("el contenedor {name} no arranca: el programa pedido no se puede ejecutar", "container {name} does not start: the requested program cannot be executed"), culprit: name, steps },
                _ => Finding { cause: "app_error", score: 0.7, title: tr!("el contenedor {name} no llegó a arrancar", "container {name} failed to start"), culprit: name, steps },
            });
            return;
        }

        // systemd no pudo ejecutar el programa
        for e in logs.iter().rev() {
            let Kind::Log { msg, .. } = &e.k else { continue };
            let path = msg.split_once("Unable to locate executable '").and_then(|x| x.1.split_once('\'')).map(|x| x.0)
                .or_else(|| msg.split_once("Failed at step EXEC spawning ").and_then(|x| x.1.split_once(": ")).map(|x| x.0));
            let Some(path) = path else { continue };
            let denied = msg.contains("Permission denied");
            let mut steps = vec![self.log_step(e)];
            let c = if denied { self.attr_change(path, e.t) } else {
                self.events(e.t - 7 * DAY, e.t).iter().rev().find(|c| matches!(&c.k, Kind::File { path: p, op: FileOp::Delete, .. } if p == path))
            };
            if let Some(c) = c {
                steps.push(Step { t: c.t, text: file_text(c) });
            }
            out.push(Finding { cause: if denied { "permissions" } else { "file_missing" }, score: 0.97,
                title: if denied { tr!("systemd no puede ejecutar {path}: permiso denegado", "systemd cannot execute {path}: permission denied") } else { tr!("no existe el programa {path}", "the program {path} does not exist") },
                culprit: path.to_string(), steps });
            break;
        }
        // Lo último que no pudo abrir; si no dice nada útil, el programa que ese
        // servicio ejecutaba antes, si alguien lo ha tocado.
        let tried = l.last_open.clone().filter(|(p, _)| !p.contains(".so") && !p.contains("/systemd/")).or_else(|| {
            let old = self.w.lives.iter().rev().find(|x| x.p.start < l.p.start && x.p.unit == l.p.unit && !x.p.unit.is_empty() && !x.p.cmd.contains("systemd-executor"))?;
            let path = old.p.cmd.split(' ').next()?.to_string();
            self.attr_change(&path, t).map(|_| (path, 13))
        });
        if let (126 | 127 | 203, Some((path, no)), true) = (l.code, &tried, out.iter().all(|f| f.score < 0.96)) {
            let missing = *no == 2;
            let ch = if missing { self.events(t - 7 * DAY, t).iter().rev().find(|c| matches!(&c.k, Kind::File { path: p, op: FileOp::Delete, .. } if p == path)) } else { self.attr_change(path, t) };
            let mut steps = vec![Step { t, text: if missing { tr!("se intenta ejecutar {path} y no existe", "{path} cannot be executed: it does not exist") } else { tr!("se intenta ejecutar {path} sin permiso", "{path} cannot be executed: permission denied") } }];
            if let Some(c) = ch {
                steps.push(Step { t: c.t, text: file_text(c) });
            }
            out.push(Finding { cause: if missing { "file_missing" } else { "permissions" }, score: if l.code == 203 || ch.is_some() { 0.95 } else { 0.8 },
                title: if missing { tr!("no existe el programa {path}", "the program {path} does not exist") } else { tr!("no hay permiso para ejecutar {path}", "no permission to execute {path}") }, culprit: path.clone(), steps });
        }

        // Permiso denegado
        if let Some(e) = find(&|n, _| n == 13) {
            let Kind::Err { arg, call, .. } = &e.k else { return };
            let ch = self.attr_change(arg, e.t);
            let mut steps = vec![Step { t: e.t, text: tr!("{name} no tiene permiso para {arg} ({call})", "{name} has no permission for {arg} ({call})") }];
            if let Some(c) = ch {
                steps.push(Step { t: c.t, text: file_text(c) });
            }
            let told = logs.iter().any(|x| matches!(&x.k, Kind::Log { msg, .. } if msg.to_ascii_lowercase().contains("permission denied") || msg.contains(arg.as_str())));
            let mut score: f32 = if ch.is_some() { 0.95 } else if told { 0.88 } else { 0.66 };
            if t - e.t > 15_000 {
                score *= 0.7;
            }
            out.push(Finding { cause: "permissions", score, title: tr!("permiso denegado en {arg}", "permission denied on {arg}"), culprit: arg.clone(), steps });
        }
    }

    /// Último cambio de permisos en la ruta o en uno de sus directorios.
    fn attr_change(&self, path: &str, t: i64) -> Option<&'a Event> {
        self.events(t - 7 * DAY, t + 100).iter().rev().find(|e| matches!(&e.k, Kind::File { path: p, op, diff, .. }
            if (*op == FileOp::Attr || (*op == FileOp::Write && (diff.starts_with("modo") || diff.starts_with("dueño")))) && (p == path || path.starts_with(&format!("{p}/")) || (!path.starts_with('/') && base(p) == base(path)))))
    }

    // ───────────── dependencias ─────────────

    fn rule_dependency(&self, l: &Life, fam: &HashSet<u32>, t: i64, logs: &[&Event], depth: u32, out: &mut Vec<Finding>) {
        let name = label(&l.p);
        let mut seen = HashSet::new();
        for e in self.events(t - MIN, t + 500).iter().rev().filter(|e| fam.contains(&e.pid)) {
            let Kind::ConnFail { port, addr, ns, .. } = &e.k else { continue };
            if !seen.insert((*port, addr.clone())) || seen.len() > 5 {
                continue;
            }
            let local = addr.starts_with("127.") || addr == "::1" || addr == "0.0.0.0" || addr == "::";
            let lst = listeners_at(self.d, e.t);
            if local && lst.iter().any(|x| x.port == *port && same_net(x.ns, *ns)) {
                continue; // p. ej. ::1 falla y 127.0.0.1 funciona
            }
            let dest = if addr.contains(':') { format!("[{addr}]:{port}") } else { format!("{addr}:{port}") };
            let mut steps = vec![Step { t: e.t, text: tr!("{name} no consigue conectar con {dest}", "{name} cannot connect to {dest}") }];
            let told = logs.iter().any(|x| matches!(&x.k, Kind::Log { msg, .. } if { let m = msg.to_ascii_lowercase(); m.contains("refused") || m.contains("connect") || m.contains(&port.to_string()) }));
            // Si vivió un buen rato con la conexión fallando, no murió por eso.
            let near = t - e.t < 10_000;
            let score = if near { if told { 0.94 } else { 0.86 } } else { 0.55 };
            // ¿Quién escuchaba ahí antes, y por qué dejó de hacerlo?
            let closed = self.events(e.t - DAY, e.t).iter().rev().find(|x| matches!(&x.k, Kind::Listen { port: p, open: false, ns: n, .. } if p == port && (!local || same_net(*n, *ns))) && (local || self.w.get(x.pid, x.t).is_some()));
            let boxed = l.p.unit.starts_with("docker:");
            // Entre contenedores no consta de quién es cada IP. Solo se señala a otro
            // contenedor si era el único que atendía ese puerto.
            let private = boxed && ["10.", "172.", "192.168.", "fd"].iter().any(|p| addr.starts_with(p));
            let peers: Vec<(&Event, &Life)> = if !private { vec![] } else {
                self.events(e.t - DAY, e.t).iter().filter(|x| matches!(&x.k, Kind::Listen { port: p, .. } if p == port))
                    .filter_map(|x| self.w.get(x.pid, x.t).map(|d| (x, d))).filter(|(_, d)| d.p.unit.starts_with("docker:") && d.p.unit != l.p.unit).collect()
            };
            let only = peers.last().filter(|(_, d)| peers.iter().all(|(_, o)| o.p.unit == d.p.unit)).and_then(|(c, d)| {
                // El proceso principal: quien escuchaba puede ser un hijo suyo.
                let m = self.w.lives.iter().filter(|x| x.p.unit == d.p.unit && x.end.is_some_and(|z| z <= e.t) && self.w.get(x.p.ppid, x.p.start).is_none_or(|p| p.p.unit != x.p.unit)).max_by_key(|x| x.end)?;
                Some((*c, m))
            });
            let dep = only.or_else(|| closed.filter(|_| local).and_then(|c| self.w.get(c.pid, c.t).map(|d| (c, d))));
            if let Some((c, d)) = dep.filter(|(_, d)| !fam.contains(&d.p.pid)) {
                let dn = label(&d.p);
                steps.push(Step { t: c.t, text: tr!("{dn} deja de escuchar en el puerto {port}", "{dn} stops listening on port {port}") });
                let end = d.end.unwrap_or(c.t);
                let root = if depth < 3 { self.explain(d, end, depth + 1).into_iter().next().filter(|f| f.score >= 0.6) } else { None };
                match root {
                    Some(r) => {
                        steps.push(Step { t: end, text: self.end_text(d) });
                        steps.extend(r.steps);
                        out.push(Finding { cause: "dependency_down", score, title: tr!("{name} depende de {dn}, que dejó de funcionar antes ({})", "{name} depends on {dn}, which went down first ({})", r.title), culprit: format!("{dn} [{}] {}", r.cause, r.culprit).trim().to_string(), steps });
                    }
                    None => out.push(Finding { cause: "dependency_down", score, title: tr!("{name} depende de {dn}, que ya no estaba en el puerto {port}", "{name} depends on {dn}, which was gone from port {port}"), culprit: dn, steps }),
                }
                continue;
            }
            out.push(Finding { cause: "dependency_down", score: score - 0.04,
                title: if local { tr!("{name} necesita algo en el puerto {port} y no hay nadie escuchando", "{name} needs something on port {port} and nobody is listening") } else { tr!("{name} no llega a {dest}", "{name} cannot reach {dest}") },
                culprit: dest, steps });
        }
    }

    // ───────────── cambios ─────────────

    /// Cuánto tiene que ver un archivo con este proceso (0 a 1).
    fn relevance(&self, l: &Life, e: &Event, logs: &[&Event]) -> f32 {
        let Kind::File { path, .. } = &e.k else { return 0.0 };
        let b = base(path);
        let mut r: f32 = 0.0;
        // Un contenedor tiene su propio /etc: el del servidor no le afecta.
        let boxed = l.p.unit.starts_with("docker:");
        if path.contains(".wants/") || (boxed && (path.ends_with(".service") || b.starts_with("ld.so.") || matches!(b, "passwd" | "group" | "shadow" | "gshadow" | "hosts" | "hostname" | "resolv.conf" | "nsswitch.conf" | "host.conf" | "gai.conf" | "localtime" | "services" | "protocols"))) {
            return 0.0;
        }
        if l.last_open.as_ref().is_some_and(|(p, _)| p == path || ((boxed || !p.starts_with('/')) && base(p) == b)) {
            r = 0.95;
        }
        for x in logs {
            let Kind::Log { msg, .. } = &x.k else { continue };
            if msg.contains(path.as_str()) {
                r = r.max(0.96);
            } else if b.len() >= 5 && b.contains('.') && mentions(msg, b) {
                r = r.max(0.9);
            }
        }
        if l.p.cmd.split([' ', '=']).any(|a| a == path || (!a.starts_with('/') && a.len() > 3 && a.contains('.') && base(a) == b)) {
            r = r.max(0.88);
        }
        if self.names(l).iter().any(|n| path.split('/').any(|c| c == n || stem(c) == n || c.starts_with(&format!("{n}.")))) {
            r = r.max(0.8);
        }
        let dns = matches!(path.as_str(), "/etc/hosts" | "/etc/resolv.conf" | "/etc/nsswitch.conf");
        if dns {
            let told = logs.iter().any(|x| matches!(&x.k, Kind::Log { msg, .. } if { let m = msg.to_ascii_lowercase(); ["name resolution", "name or service", "resolve", "getaddrinfo", "enotfound", "no such host", "eai_again", "unknown host"].iter().any(|w| m.contains(w)) }));
            r = r.max(if told { 0.93 } else { 0.2 });
        }
        r
    }

    fn rule_change(&self, l: &Life, fam: &HashSet<u32>, t: i64, logs: &[&Event], out: &mut Vec<Finding>) {
        let name = label(&l.p);
        let quick = t - l.p.start < 20_000;
        let by_itself = l.code != 0 || matches!(l.sig, 4 | 6 | 7 | 8 | 11);
        // Última vez que este programa arrancó y aguantó: los cambios previos quedan exculpados.
        let good = self.w.same_program(l).filter(|x| x.p.start < l.p.start && !x.replaced && x.p.pid != l.p.pid)
            .filter(|x| x.end.unwrap_or(i64::MAX) - x.p.start > 20_000 || x.end.is_some_and(|_| !x.failed() || x.sig == 15) || (x.end.unwrap_or(0) - x.p.start) > 2 * (t - l.p.start).max(1000))
            .map(|x| x.p.start).max();
        let mut best: Option<(f32, &Event)> = None;
        // De cada archivo cuenta cómo quedó: el último cambio tapa a los anteriores.
        let mut done = HashSet::new();
        for e in self.events(t - 7 * DAY, t + 500).iter().rev() {
            if let Kind::File { path, .. } = &e.k {
                if !fam.contains(&e.pid) && !done.insert(path) {
                    continue;
                }
            }
            if !matches!(e.k, Kind::File { .. }) || fam.contains(&e.pid) {
                continue;
            }
            let mut s = self.relevance(l, e, logs);
            if s < 0.1 {
                continue;
            }
            s *= if e.t < l.p.start {
                if good.is_some_and(|g| e.t < g - 500) { 0.15 }
                else if !quick { 0.45 }
                else if good.is_some() { 1.0 }
                else if l.p.start - e.t < 10 * MIN { 0.97 }
                else if l.p.start - e.t < DAY { 0.9 }
                else { 0.75 }
            } else if t - e.t < 10_000 { 0.97 } else { 0.5 };
            if !by_itself {
                s *= 0.2;
            }
            if best.is_none_or(|b| s > b.0) {
                best = Some((s, e));
            }
        }
        // Un archivo que falta sin que se viera borrarlo.
        if let Some((p, 2)) = &l.last_open {
            let told = logs.iter().any(|x| matches!(&x.k, Kind::Log { msg, .. } if msg.contains(p.as_str()) || (base(p).len() > 4 && mentions(msg, base(p)))));
            let arg = l.p.cmd.split([' ', '=']).any(|a| a == p);
            if (told || arg) && quick && best.is_none_or(|b| b.0 < 0.85) {
                out.push(Finding { cause: "file_missing", score: if told { 0.88 } else { 0.8 }, title: tr!("falta el archivo {p}", "file {p} is missing"), culprit: p.clone(),
                    steps: vec![Step { t, text: tr!("{name} intenta abrir {p} y no existe", "{name} tries to open {p}, which does not exist") }] });
            }
        }
        let Some((score, e)) = best.filter(|b| b.0 >= 0.3) else { return };
        let Kind::File { path, op, diff, .. } = &e.k else { return };
        let mut steps = vec![];
        // El primer mensaje que lo nombra suele ser el concreto; los siguientes, el resumen.
        if let Some(x) = logs.iter().find(|x| x.t > e.t - 500 && matches!(&x.k, Kind::Log { msg, .. } if msg.contains(base(path)))).or_else(|| logs.last()) {
            steps.push(self.log_step(x));
        }
        steps.push(Step { t: e.t, text: file_text(e) });
        if let Some(j) = self.job(e.pid, e.t).filter(|j| j.p.pid != e.pid) {
            self.origin(j, &mut steps);
        }
        let bin = ["/bin/", "/sbin/", "/lib/", "/lib64/"].iter().any(|d| path.contains(d)) && diff.contains("bytes");
        let (cause, title) = match op {
            FileOp::Delete | FileOp::Rename => ("file_missing", tr!("borraron {path}", "{path} was deleted")),
            FileOp::Attr => ("permissions", tr!("cambiaron los permisos de {path}", "permissions of {path} changed")),
            _ if bin => ("binary_changed", tr!("se actualizó {path}", "{path} was updated")),
            _ => ("bad_config", tr!("cambio en {path}", "change in {path}")),
        };
        out.push(Finding { cause, score, title, culprit: path.clone(), steps });
    }

    fn log_step(&self, e: &Event) -> Step {
        let Kind::Log { src, msg, .. } = &e.k else { return Step { t: e.t, text: String::new() } };
        Step { t: e.t, text: format!("{}: «{}»", base(src), clip(msg, 200)) }
    }

    fn rule_log(&self, l: &Life, t: i64, logs: &[&Event], out: &mut Vec<Finding>) {
        let name = label(&l.p);
        let bad = |e: &&&Event| matches!(&e.k, Kind::Log { src, prio, .. } if src != "kernel" && src != "systemd" && *prio <= 6) && t - e.t < 30_000;
        let Some(e) = logs.iter().rev().find(bad) else { return };
        let Kind::Log { msg, .. } = &e.k else { return };
        out.push(Finding { cause: "app_error", score: 0.6, title: tr!("error del propio programa: «{}»", "error in the program itself: “{}”", clip(msg, 140)), culprit: name, steps: vec![self.log_step(e)] });
    }

    // ───────────── conjunto ─────────────

    pub fn explain(&self, l: &Life, t: i64, depth: u32) -> Vec<Finding> {
        let fam = self.family(l, t);
        let logs = self.logs_of(l, &fam, l.p.start.max(t - 2 * MIN) - 200, t + 2000);
        let mut out = vec![];
        self.rule_oom(l, &fam, t, &logs, &mut out);
        self.rule_disk(l, &fam, t, &logs, &mut out);
        self.rule_signal(l, &fam, t, &mut out);
        self.rule_errors(l, &fam, t, &logs, &mut out);
        self.rule_dependency(l, &fam, t, &logs, depth, &mut out);
        self.rule_change(l, &fam, t, &logs, &mut out);
        self.rule_log(l, t, &logs, &mut out);
        // Un fallo interno tras cambiar el binario o la configuración apunta al cambio.
        if let (Some(c), Some(f)) = (out.iter().position(|f| f.cause == "crash"), out.iter().find(|f| matches!(f.cause, "binary_changed" | "bad_config") && f.score > 0.7)) {
            let s = f.score;
            out[c].score = out[c].score.min(s - 0.05);
        }
        // Si lo mataron desde fuera, sus propios errores no son la causa.
        if l.sig == 9 && out.iter().any(|f| f.score >= 0.95 && matches!(f.cause, "killed" | "oom")) {
            out.iter_mut().filter(|f| !matches!(f.cause, "killed" | "oom")).for_each(|f| f.score *= 0.5);
        }
        for f in &mut out {
            f.steps.sort_by_key(|s| std::cmp::Reverse(s.t));
            f.steps.dedup();
        }
        out.sort_by(|a, b| b.score.total_cmp(&a.score));
        out
    }

    pub fn end_text(&self, l: &Life) -> String {
        let n = label(&l.p);
        let up = fmt_dur(l.end.unwrap_or(l.p.start) - l.p.start);
        if l.sig != 0 {
            let s = sig_name(l.sig);
            tr!("{n} termina por {s} (llevaba {up})", "{n} is terminated by {s} (up {up})")
        } else if !l.known {
            tr!("{n} desaparece (llevaba {up})", "{n} disappears (up {up})")
        } else {
            let c = l.code;
            tr!("{n} termina con código {c} (llevaba {up})", "{n} exits with code {c} (up {up})")
        }
    }

    /// Muertes que importan, de todo o de lo que pida `target`. Las de una misma
    /// racha (un servicio que reintenta) cuentan una vez, por la primera.
    pub fn deaths(&self, target: Option<&str>, from: i64, to: i64) -> Vec<&Life> {
        let mut v: Vec<&Life> = self.w.lives.iter().filter(|l| !l.replaced && l.end.is_some_and(|e| e >= from && e <= to) && l.p.comm != "blackbox" && !self.failed_exec(l)).collect();
        match target {
            Some(tg) => {
                let top = v.iter().map(|l| matches(&l.p, tg)).max().unwrap_or(0);
                v.retain(|l| top > 0 && matches(&l.p, tg) == top);
                // Mejor el proceso principal que sus ayudantes.
                let pids: HashSet<u32> = v.iter().map(|l| l.p.pid).collect();
                let main: Vec<&Life> = v.iter().copied().filter(|l| !pids.contains(&l.p.ppid)).collect();
                if main.iter().any(|l| l.failed()) || !v.iter().any(|l| l.failed()) {
                    v = main;
                }
            }
            None => v.retain(|l| {
                if !l.failed() {
                    return false;
                }
                // De un servicio cuenta el proceso principal; de cron, el trabajo entero.
                let parent = self.w.get(l.p.ppid, l.p.start);
                let by_cron = parent.is_some_and(|p| matches!(p.p.comm.as_str(), "cron" | "crond"));
                let top = by_cron || l.p.ppid <= 1 || parent.is_none_or(|p| p.p.unit != l.p.unit);
                let daemon = (top && (l.p.unit.ends_with(".service") || l.p.unit.starts_with("docker:"))) || by_cron || self.w.listened(l);
                let shell = SHELLS.contains(&l.p.comm.trim_start_matches('-')) && label(&l.p) == l.p.comm;
                (l.failed() && daemon && !shell && !(l.p.comm.starts_with("sshd") && l.p.ppid > 1) && l.sig != 2 && l.sig != 13) || matches!(l.sig, 4 | 6 | 7 | 8 | 11) || self.oomed(l)
            }),
        }
        v.sort_by_key(|l| l.end);
        let mut out: Vec<&Life> = vec![];
        // ¿Funcionó bien entre un fallo y otro? Entonces son dos averías.
        let healthy_between = |a: &Life, b: &Life| self.w.same_program(b).any(|x| {
            let up = x.end.unwrap_or(i64::MAX).min(b.end.unwrap()) - x.p.start;
            !x.replaced && x.p.start >= a.end.unwrap() && x.p.start <= b.p.start
                && up >= 3000 && (x.p.pid != b.p.pid || up > 20_000) && (!x.failed() || self.orderly(x) || up > 20_000)
        });
        for l in v {
            let same = out.iter().rev().take(20).position(|o| ((o.code, o.sig) == (l.code, l.sig) || !o.failed() || self.orderly(o)) && label(&o.p) == label(&l.p) && o.p.unit == l.p.unit && l.end.unwrap() - o.end.unwrap() < 5 * MIN && !healthy_between(o, l));
            match same.map(|i| out.len() - 1 - i) {
                // Un reinicio ordenado seguido de un arranque fallido: lo interesante es el fallo.
                Some(i) if l.failed() && (!out[i].failed() || self.orderly(out[i])) => out[i] = l,
                Some(i) if !target.is_some() || (out[i].failed() && (l.end.unwrap() - out[i].end.unwrap() < 2 * MIN)) => {}
                _ => out.push(l),
            }
        }
        out
    }

    /// Un `docker exec` que no encontró su programa: el contenedor sigue como estaba.
    fn failed_exec(&self, l: &Life) -> bool {
        let end = l.end.unwrap_or(i64::MAX);
        launcher(&l.p) && self.w.lives.iter().any(|x| x.p.unit == l.p.unit && x.p.start < l.p.start && x.end.is_none_or(|e| e > end) && !launcher(&x.p))
    }

    fn orderly(&self, l: &Life) -> bool { matches!(l.sig, 1 | 2 | 15) || l.code == 143 || l.code == 130 }
    fn oomed(&self, l: &Life) -> bool {
        let t = l.end.unwrap_or(0);
        l.sig == 9 && self.events(t - 10_000, t + 1000).iter().any(|e| e.pid == l.p.pid && matches!(e.k, Kind::Oom { .. }))
    }

    /// Vivo pero con problemas: errores del kernel o conexiones fallidas.
    fn degraded(&self, target: &str, from: i64, to: i64, at: i64) -> Option<(&Life, i64)> {
        self.events(from, to).iter().filter(|e| matches!(e.k, Kind::Err { .. } | Kind::ConnFail { .. })).filter_map(|e| {
            let l = self.w.ancestors(e.pid, e.t).into_iter().find(|l| matches(&l.p, target) >= 2)?;
            Some((l, e.t))
        }).min_by_key(|x| (x.1 - at).abs())
    }

    fn context(&self, t: i64) -> Vec<String> {
        let g = |n: &str| self.d.at(n, t);
        let mut v = vec![];
        if let (Some(u), Some(s)) = (g("cpu.user"), g("cpu.sys")) {
            let io = g("cpu.iowait").unwrap_or(0) / 100;
            v.push(tr!("CPU {} % (espera de disco {io} %)", "CPU {}% (iowait {io}%)", (u + s) / 100));
        }
        if let (Some(a), Some(tot)) = (g("mem.avail"), g("mem.total")) {
            let (a, tot) = (fmt_bytes(a), fmt_bytes(tot));
            v.push(tr!("memoria libre {a} de {tot}", "free memory {a} of {tot}"));
        }
        for m in self.mounts() {
            if let Some((f, i)) = self.disk_level(&m, t).filter(|(f, i)| *f < 0.1 || *i < 0.05) {
                let p = 100.0 - f.min(i) * 100.0;
                v.push(tr!("{m} al {p:.0} %", "{m} at {p:.0}%"));
            }
        }
        v
    }

    pub fn why(&self, target: Option<&str>, at: Option<i64>, from: i64, to: i64) -> Report {
        let mut rep = Report { symptom: None, confidence: None, best: None, others: vec![], context: vec![], notes: vec![] };
        let anchor = at.unwrap_or(to);
        // Con hora: lo más cercano dentro de la media hora. Sin hora: lo último.
        let (a, b) = at.map_or((from, to), |t| ((t - 30 * MIN).max(from), (t + 5 * MIN).min(to)));
        let mut deaths = self.deaths(target, a, b);
        if deaths.iter().any(|l| l.failed()) {
            deaths.retain(|l| l.failed());
        }
        let pick = deaths.into_iter().min_by_key(|l| (l.end.unwrap() - anchor).abs());
        let alive = target.and_then(|tg| self.degraded(tg, a, b, anchor));
        let reboot = self.reboots(a, b).into_iter().min_by_key(|r| (r.symptom.as_ref().map_or(0, |s| s.t) - anchor).abs());
        if let Some(r) = reboot.filter(|r| target.is_none() || pick.is_some_and(|l| (l.end.unwrap() - r.symptom.as_ref().unwrap().t).abs() < 5000)) {
            if target.is_none() || alive.is_none() {
                return r;
            }
        }
        // Una muerte limpia pesa menos que un error reciente en un proceso vivo.
        let (l, t, kind) = match (pick, alive) {
            (Some(l), _) if l.failed() || !l.known => (l, l.end.unwrap(), "exit"),
            (_, Some((l, t))) => (l, t, "degraded"),
            (Some(l), None) => (l, l.end.unwrap(), "exit"),
            (None, None) => {
                if let Some(r) = target.and_then(|tg| self.unit_failure(tg, a, b, anchor)) {
                    return r;
                }
                if let Some(tg) = target {
                    let known = self.w.lives.iter().any(|l| matches(&l.p, tg) >= 2);
                    rep.notes.push(if known { tr!("«{tg}» no falló en ese periodo, que yo haya visto.", "“{tg}” did not fail in that period, as far as I saw.") }
                        else { tr!("No he visto ningún proceso ni servicio llamado «{tg}» en ese periodo.", "I saw no process or service called “{tg}” in that period.") });
                } else {
                    rep.notes.push(tr!("No hay ninguna avería registrada en ese periodo.", "No failure was recorded in that period."));
                }
                return rep;
            }
        };
        let text = if kind == "exit" { self.end_text(l) } else {
            let n = label(&l.p);
            tr!("{n} sigue vivo, pero con errores", "{n} is alive, but hitting errors")
        };
        rep.symptom = Some(Symptom { t, pid: l.p.pid, name: label(&l.p), text, kind });
        rep.context = self.context(t);
        let f = self.explain(l, t, 0);
        if l.known && !l.failed() && kind == "exit" && !f.iter().any(|x| x.cause == "killed") {
            rep.notes.push(tr!("Terminó con normalidad (código 0): no parece una avería.", "It ended normally (code 0): this does not look like a failure."));
            return rep;
        }
        self.conclude(&mut rep, f);
        self.gaps(&mut rep, t);
        rep
    }

    fn conclude(&self, rep: &mut Report, mut f: Vec<Finding>) {
        f.retain(|x| x.score >= 0.4);
        if f.is_empty() || f[0].score < 0.5 {
            rep.notes.push(tr!("No sé por qué: no hay pruebas suficientes en lo grabado.", "I don't know why: the recording has no sufficient evidence."));
            rep.others = f;
            return;
        }
        let best = f.remove(0);
        let mut c = if best.score >= 0.85 { Confidence::High } else if best.score >= 0.65 { Confidence::Medium } else { Confidence::Low };
        if f.first().is_some_and(|o| best.score - o.score < 0.03 && o.cause != best.cause) && c == Confidence::High {
            c = Confidence::Medium;
        }
        // Con una causa clara, las conjeturas flojas solo despistan.
        if c == Confidence::High {
            f.retain(|x| x.score >= 0.8);
        }
        f.retain(|x| x.culprit.is_empty() || x.culprit != best.culprit);
        rep.confidence = Some(c);
        rep.best = Some(best);
        f.truncate(3);
        rep.others = f;
    }

    /// Avisa si justo antes no se estaba grabando.
    fn gaps(&self, rep: &mut Report, t: i64) {
        if let Some(s) = self.d.series.get("tick") {
            let i = s.partition_point(|p| p.0 <= t);
            for w in s[i.saturating_sub(120)..(i + 1).min(s.len())].windows(2) {
                if w[1].0 - w[0].0 > 60_000 {
                    let (a, b) = (fmt_rel_day(w[0].0, t), fmt_rel_day(w[1].0, t));
                    rep.notes.push(tr!("Ojo: no hay grabación entre {a} y {b}.", "Note: nothing was recorded between {a} and {b}."));
                }
            }
        }
        if self.events(t - 10 * MIN, t).iter().any(|e| matches!(e.k, Kind::Dropped { .. })) {
            rep.notes.push(tr!("Ojo: se perdieron eventos por exceso de actividad.", "Note: some events were lost due to heavy load."));
        }
    }

    /// Un servicio que falla sin llegar a tener proceso.
    fn unit_failure(&self, target: &str, a: i64, b: i64, at: i64) -> Option<Report> {
        let tg = target.trim_end_matches(".service");
        let find = |name: fn(&str) -> &str| self.events(a, b).iter().filter_map(|e| match &e.k {
            Kind::Unit { unit, state, detail } if matches!(state.as_str(), "failed" | "start_failed" | "exited") && name(unit).eq_ignore_ascii_case(tg) => Some((e, unit, detail)),
            _ => None,
        }).min_by_key(|x| (x.0.t - at).abs());
        // Entero primero: en «php8.2-fpm» el punto es parte del nombre.
        let (e, unit, detail) = find(unit_stem).or_else(|| find(stem))?;
        let fake = Life { p: Proc { comm: tg.into(), cmd: tg.into(), unit: unit.clone(), start: e.t, ..Default::default() }, end: Some(e.t), code: 1, sig: 0, known: true, last_open: None, t_seen: e.t, replaced: false };
        let mut rep = Report {
            symptom: Some(Symptom { t: e.t, pid: 0, name: tg.into(), text: tr!("{unit} falla ({detail})", "{unit} fails ({detail})"), kind: "unit" }),
            confidence: None, best: None, others: vec![], context: self.context(e.t), notes: vec![],
        };
        let f = self.explain(&fake, e.t, 0);
        self.conclude(&mut rep, f);
        Some(rep)
    }

    // ───────────── reinicios ─────────────

    fn reboots(&self, a: i64, b: i64) -> Vec<Report> {
        let mut out = vec![];
        let mut prev: Option<(&str, i64)> = None;
        for (i, e) in self.d.events.iter().enumerate() {
            let Kind::Start { boot, .. } = &e.k else { continue };
            // Cada arranque se explica solo con lo ocurrido desde el anterior.
            if let Some((_, since)) = prev.filter(|(pb, _)| pb != boot) {
                let before = &self.d.events[..i];
                let last = before.last().map_or(e.t, |x| x.t).max(self.d.series.get("tick").and_then(|s| s[..s.partition_point(|p| p.0 < e.t - 500)].last().map(|p| p.0)).unwrap_or(0));
                if last >= a && last <= b || e.t >= a && e.t <= b {
                    out.push(self.reboot(before, since, last, e.t));
                }
            }
            prev = Some((boot, e.t));
        }
        out
    }

    fn reboot(&self, before: &[Event], since: i64, last: i64, up: i64) -> Report {
        let clean = before.iter().rev().take(200).any(|e| matches!(e.k, Kind::Stop) && e.t > since && last - e.t < 10_000);
        let order = self.w.lives.iter().filter(|l| l.p.start > since.max(last - 3 * MIN) && l.p.start <= last + 1000).rfind(|l| matches!(l.p.comm.as_str(), "reboot" | "shutdown" | "poweroff" | "halt") || (l.p.comm == "systemctl" && ["reboot", "poweroff", "halt", "kexec"].iter().any(|v| mentions(&l.p.cmd, v))));
        let panic = before.iter().rev().take_while(|e| last - e.t < 5 * MIN).find(|e| matches!(&e.k, Kind::Log { src, msg, .. } if src == "kernel" && ["panic", "BUG:", "Oops", "hung task", "Machine check", "thermal", "watchdog: "].iter().any(|w| msg.contains(w))));
        let d = fmt_dur(up - last);
        let mut rep = Report {
            symptom: Some(Symptom { t: last, pid: 0, name: tr!("la máquina", "the machine"), text: tr!("la máquina se reinicia (sin grabación durante {d})", "the machine reboots (no recording for {d})"), kind: "reboot" }),
            confidence: None, best: None, others: vec![], context: self.context(last), notes: vec![],
        };
        let mk = |cause, score, title, culprit, steps| vec![Finding { cause, score, title, culprit, steps }];
        let f = if let Some(o) = order {
            let (u, c) = (user_name(o.p.login.unwrap_or(o.p.uid)), clip(&o.p.cmd, 80));
            let mut steps = vec![];
            self.origin(self.job(o.p.pid, o.p.start).unwrap_or(o), &mut steps);
            mk("reboot", 0.95, tr!("{u} la reinició con «{c}»", "{u} rebooted it with “{c}”"), c, steps)
        } else if let Some(p) = panic {
            mk("kernel_panic", 0.88, tr!("fallo del kernel", "kernel failure"), "kernel".into(), vec![self.log_step(p)])
        } else if clean && self.w.lives.iter().any(|l| l.p.start > last - 20_000 && l.p.start <= last + 1000 && ((l.p.comm == "systemctl" && mentions(&l.p.cmd, "blackbox")) || mentions(&l.p.cmd, "blackbox uninstall") || mentions(&l.p.cmd, "blackbox install"))) {
            rep.notes.push(tr!("El grabador se había parado a mano antes: no sé qué pasó después.", "The recorder had been stopped by hand before: I do not know what happened next."));
            vec![]
        } else if clean {
            mk("reboot", 0.7, tr!("apagado ordenado, sin orden visible (¿botón, hipervisor?)", "orderly shutdown with no visible command (button, hypervisor?)"), String::new(), vec![])
        } else {
            mk("power_loss", 0.7, tr!("corte brusco: se fue la luz, la resetearon o se colgó el kernel", "abrupt stop: power loss, hard reset or kernel hang"), String::new(), vec![Step { t: last, text: tr!("la grabación se corta sin apagado ordenado", "the recording stops with no orderly shutdown") }])
        };
        self.conclude(&mut rep, f);
        rep
    }

    /// Todas las averías del periodo, de más antigua a más reciente.
    pub fn incidents(&self, from: i64, to: i64) -> Vec<Report> {
        let mut out: Vec<Report> = self.reboots(from, to);
        for l in self.deaths(None, from, to) {
            let t = l.end.unwrap();
            // Al apagar cae todo: ya lo cuenta el reinicio.
            if out.iter().any(|r| r.symptom.as_ref().is_some_and(|s| s.kind == "reboot" && s.t - t < 90_000 && t <= s.t + 1000)) {
                continue;
            }
            let mut rep = Report { symptom: Some(Symptom { t, pid: l.p.pid, name: label(&l.p), text: self.end_text(l), kind: "exit" }), confidence: None, best: None, others: vec![], context: self.context(t), notes: vec![] };
            let f = self.explain(l, t, 0);
            self.conclude(&mut rep, f);
            out.push(rep);
        }
        out.sort_by_key(|r| r.symptom.as_ref().map_or(0, |s| s.t));
        out
    }

    /// Para un informe: las averías de la lista y, aparte, los servicios que fallaron
    /// sin llegar a tener proceso, que solo salen si se pregunta por ellos.
    pub fn saved(&self, from: i64, to: i64) -> (Vec<Saved>, Vec<Saved>) {
        let mut list: Vec<Saved> = self.incidents(from, to).into_iter().map(|report| Saved { names: report.symptom.iter().map(|s| s.name.clone()).collect(), report }).collect();
        // De quién es cada una. Las muertes de una misma racha son de la última que empezó antes.
        let mut own: HashMap<(String, &str), Vec<(i64, usize)>> = HashMap::new();
        for (i, s) in list.iter().enumerate() {
            let Some(s) = s.report.symptom.as_ref().filter(|s| s.kind == "exit") else { continue };
            if let Some(l) = self.w.lives.iter().find(|l| l.p.pid == s.pid && l.end == Some(s.t)) {
                own.entry((label(&l.p), &l.p.unit)).or_default().push((s.t, i));
            }
        }
        for l in self.w.lives.iter().filter(|l| l.failed() && l.end.is_some_and(|e| e <= to)) {
            let Some(v) = own.get(&(label(&l.p), l.p.unit.as_str())) else { continue };
            let Some((_, i)) = v.iter().rev().find(|(t, _)| *t <= l.end.unwrap()) else { continue };
            let first = l.p.cmd.split(' ').next().unwrap_or("");
            let mut names = vec![l.p.pid.to_string(), l.p.comm.clone(), l.p.unit.trim_start_matches("docker:").to_string()];
            if !is_interp(first) {
                names.push(base(first).trim_end_matches(':').to_string());
            }
            for n in names {
                if !n.is_empty() && !list[*i].names.contains(&n) {
                    list[*i].names.push(n);
                }
            }
        }
        let seen: HashSet<&str> = own.keys().map(|k| k.1).collect();
        let units: BTreeSet<&str> = self.events(from, to).iter().filter_map(|e| match &e.k {
            Kind::Unit { unit, state, .. } if matches!(state.as_str(), "failed" | "start_failed") && !seen.contains(unit.as_str()) => Some(unit.as_str()),
            _ => None,
        }).collect();
        let units = units.into_iter().filter_map(|u| Some(Saved { report: self.unit_failure(u, from, to, to)?, names: vec![u.to_string()] })).collect();
        (list, units)
    }
}

fn oom_target(e: &Event) -> u32 {
    match &e.k { Kind::Log { msg, .. } => oom_pid(msg).unwrap_or(0), _ => e.pid }
}

/// «Out of memory: Killed process 1234 (name)»
fn oom_pid(m: &str) -> Option<u32> {
    m.split("Killed process ").nth(1)?.split(' ').next()?.parse().ok()
}

/// Puerto en un mensaje como «bind 0.0.0.0:8080: address already in use».
fn port_in(m: &str) -> Option<u16> {
    let n = |s: &str| s.chars().take_while(char::is_ascii_digit).collect::<String>().parse::<u16>().ok().filter(|p| *p > 0);
    let l = m.to_ascii_lowercase();
    m.match_indices(':').filter_map(|(i, _)| n(&m[i + 1..])).find(|p| *p > 59)
        .or_else(|| l.find("port ").and_then(|i| n(&l[i + 5..])))
        .or_else(|| l.find("port=").and_then(|i| n(&l[i + 5..])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(comm: &str, cmd: &str) -> Proc { Proc { pid: 5, comm: comm.into(), cmd: cmd.into(), ..Default::default() } }

    #[test]
    fn nombres() {
        assert_eq!(label(&p("bash", "/bin/bash /opt/backup.sh -v")), "backup.sh");
        assert_eq!(label(&p("python3", "python3 -u /srv/app.py")), "app.py");
        assert_eq!(label(&p("sh", "/bin/sh -c /opt/limpia.sh >/dev/null")), "limpia.sh");
        assert_eq!(label(&p("sh", "/bin/sh -c /usr/bin/python3 -u /opt/x.py 2>&1 | head")), "x.py");
        assert_eq!(label(&p("nginx", "nginx: master process")), "nginx");
        assert_eq!(label(&p("voucherdaemon99", "/usr/local/bin/python3 /a/voucherdaemon997")), "voucherdaemon997");
        assert_eq!(label(&p("systemd-network", "/usr/lib/systemd/systemd-networkd")), "systemd-networkd");
        assert!(matches(&p("bash", "bash /opt/backup.sh"), "backup") == 3);
        assert!(matches(&p("vim", "vim /etc/nginx/nginx.conf"), "nginx") == 0, "editar su config no es ser nginx");
        assert!(mentions("error in app.conf:3", "app.conf") && !mentions("myapp.conf", "app.conf"));
        assert_eq!(port_in("12:30:15 bind 0.0.0.0:8080: address already in use"), Some(8080));
        assert_eq!(oom_pid("Out of memory: Killed process 42 (x) total-vm"), Some(42));
    }

    fn ex(t: i64, pid: u32, ppid: u32, cmd: &str) -> Event {
        let comm = base(cmd.split(' ').next().unwrap()).to_string();
        Event { t, pid, k: Kind::Exec { p: ExecInfo { ppid, comm, cmd: cmd.into(), uid: 0, login: None, unit: String::new(), start: t } } }
    }
    fn exit(t: i64, pid: u32, code: i32, sig: i32) -> Event {
        Event { t, pid, k: Kind::Exit { comm: String::new(), code, sig, last_open: None, known: true } }
    }
    fn run(events: Vec<Event>, target: &str) -> Report {
        let d = Data { events, ..Default::default() };
        let to = d.events.last().unwrap().t + 1000;
        Ctx::new(&d).why(Some(target), None, 0, to)
    }

    #[test]
    fn sin_pruebas_no_inventa() {
        // Muere con código 1 y, cerca, cambia un archivo que no tiene nada que ver.
        let r = run(vec![
            ex(1000, 10, 1, "/usr/bin/miapp"),
            Event { t: 49_000, pid: 99, k: Kind::File { path: "/etc/motd".into(), op: FileOp::Write, by: String::new(), user: None, diff: String::new() } },
            exit(50_000, 10, 1, 0),
        ], "miapp");
        assert!(r.best.is_none() && r.symptom.is_some(), "{r:?}");
    }

    #[test]
    fn muerte_limpia_no_es_averia() {
        let r = run(vec![ex(1000, 10, 1, "/usr/bin/miapp"), exit(50_000, 10, 0, 0)], "miapp");
        assert!(r.best.is_none() && !r.notes.is_empty());
    }

    #[test]
    fn cambio_exculpado_por_arranque_posterior_correcto() {
        let cfg = |t| Event { t, pid: 99, k: Kind::File { path: "/etc/miapp/x.conf".into(), op: FileOp::Write, by: "vim".into(), user: Some(0), diff: "-a\n+b".into() } };
        let mut ev = vec![ex(1000, 10, 1, "/usr/bin/miapp"), exit(60_000, 10, 0, 15), cfg(61_000), ex(62_000, 11, 1, "/usr/bin/miapp"), exit(62_500, 11, 1, 0)];
        assert_eq!(run(ev.clone(), "miapp").best.unwrap().cause, "bad_config");
        // Mismo cambio, pero después arrancó bien una vez.
        ev.splice(3.., [ex(62_000, 11, 1, "/usr/bin/miapp"), exit(200_000, 11, 0, 0), ex(900_000, 12, 1, "/usr/bin/miapp"), exit(900_500, 12, 1, 0)]);
        assert!(run(ev, "miapp").best.is_none());
    }

    fn in_unit(mut v: Vec<Event>, unit: &str) -> Vec<Event> {
        for e in &mut v {
            if let Kind::Exec { p } = &mut e.k { p.unit = unit.into(); }
        }
        v
    }
    fn enospc(t: i64, pid: u32) -> Event {
        Event { t, pid, k: Kind::Err { errno: 28, call: "write".into(), comm: "x".into(), count: 1, arg: String::new(), ns: 0 } }
    }

    /// Dos trabajos de cron comparten unidad, no averías.
    #[test]
    fn la_unidad_no_mezcla_programas_ajenos() {
        let jobs = || vec![ex(500, 9, 1, "/usr/sbin/cron -f"), ex(1000, 10, 9, "/usr/bin/miapp"), ex(1000, 20, 9, "/usr/bin/vecino"), ex(1000, 30, 9, "/usr/bin/asesino")];
        let mut v = jobs();
        v.extend([enospc(49_000, 20), exit(50_000, 10, 1, 0)]);
        assert!(run(in_unit(v, "cron.service"), "miapp").best.is_none(), "el disco lleno es del vecino");
        let mut v = jobs();
        v.extend([Event { t: 50_000, pid: 10, k: Kind::Signal { sig: 15, from: 30, from_comm: "asesino".into(), kernel: false } }, exit(50_001, 10, 0, 15)]);
        assert_eq!(run(in_unit(v, "cron.service"), "miapp").best.unwrap().culprit, "asesino");
    }

    /// Pero en un servicio normal el error de un worker, o de un ayudante, sí cuenta.
    #[test]
    fn la_unidad_reune_a_los_del_mismo_servicio() {
        let v = vec![ex(1000, 10, 1, "/usr/bin/miapp"), ex(1100, 11, 10, "/usr/bin/worker"), enospc(49_000, 11), exit(50_000, 10, 1, 0)];
        assert_eq!(run(in_unit(v, "miapp.service"), "miapp").best.unwrap().cause, "disk_full");
        let v = vec![ex(1000, 10, 1, "/usr/bin/miapp"), ex(1100, 11, 1, "/usr/bin/ayudante"), enospc(49_000, 11), exit(50_000, 10, 1, 0)];
        assert_eq!(run(in_unit(v, "miapp.service"), "miapp").best.unwrap().cause, "disk_full");
    }

    #[test]
    fn servicio_con_punto_en_el_nombre() {
        let u = |unit: &str| Event { t: 50_000, pid: 0, k: Kind::Unit { unit: unit.into(), state: "failed".into(), detail: "exit-code".into() } };
        for (unit, tg) in [("php8.2-fpm.service", "php8.2-fpm"), ("php8.2-fpm.service", "PHP8.2-fpm.service"), ("datos.mount", "datos")] {
            assert!(run(vec![ex(1000, 10, 1, "/usr/bin/otro"), u(unit)], tg).symptom.is_some(), "{unit}");
        }
    }

    /// El lanzador muere ya dentro del contenedor: runc en Docker, crun en Podman.
    #[test]
    fn contenedor_sin_su_programa() {
        for (cli, launcher) in [("docker", "runc init"), ("podman", "/usr/bin/crun --systemd-cgroup create")] {
            let mut v = vec![ex(1000, 10, 1, &format!("{cli} run -d --name roto mini /bin/noexiste"))];
            v.push(ex(1090, 12, 1, launcher));
            v.extend(in_unit(vec![ex(1100, 11, 12, launcher)], "docker:roto"));
            // Según quién llegue antes, muere solo o lo remata su padre.
            let kill = Event { t: 1100, pid: 11, k: Kind::Signal { sig: 9, from: 12, from_comm: "crun".into(), kernel: false } };
            for end in [vec![exit(1101, 11, 1, 0)], vec![kill, exit(1101, 11, 0, 9)]] {
                let mut v = v.clone();
                v.extend(end);
                v.push(exit(1150, 10, 127, 0));
                let b = run(v, "roto").best.unwrap();
                assert_eq!((b.cause, b.culprit.as_str()), ("file_missing", "roto"), "{cli}");
            }
        }
    }

    #[test]
    fn un_exec_fallido_no_es_una_averia() {
        for (cli, l) in [("docker", "runc init"), ("podman", "/usr/bin/crun exec")] {
            let mut v = in_unit(vec![ex(1000, 10, 1, "/usr/bin/servidor")], "docker:web");
            v.push(ex(60_000, 20, 1, &format!("{cli} exec web /bin/nope")));
            v.extend(in_unit(vec![ex(60_100, 21, 1, l)], "docker:web"));
            v.extend([exit(60_101, 21, 1, 0), exit(60_150, 20, 127, 0)]);
            let d = Data { events: v, ..Default::default() };
            assert!(Ctx::new(&d).incidents(0, 70_000).is_empty(), "{cli}");
            assert!(Ctx::new(&d).why(Some("web"), None, 0, 70_000).best.is_none(), "{cli}");
        }
    }

    /// En un informe se encuentra lo mismo que preguntando al motor.
    #[test]
    fn nombres_en_un_informe() {
        let mut v = in_unit(vec![ex(1000, 10, 1, "/usr/sbin/nginx -g x"), ex(2000, 20, 1, "/usr/bin/python3 /opt/caja.py")], "docker:web");
        if let Kind::Exec { p } = &mut v[1].k { p.unit = "cobros.service".into(); }
        // Un servicio que reintenta: una avería, tres PID.
        v.push(exit(5000, 20, 1, 0));
        for (t, pid) in [(6000, 21), (8000, 22)] {
            v.extend(in_unit(vec![ex(t, pid, 1, "/usr/bin/python3 /opt/caja.py")], "cobros.service"));
            v.push(exit(t + 500, pid, 1, 0));
        }
        v.push(exit(9000, 10, 1, 0));
        v.push(Event { t: 9500, pid: 0, k: Kind::Unit { unit: "roto.service".into(), state: "start_failed".into(), detail: "resources".into() } });
        v.push(Event { t: 9600, pid: 0, k: Kind::Unit { unit: "cobros.service".into(), state: "failed".into(), detail: "exit-code".into() } });
        let d = Data { events: v, ..Default::default() };
        let (list, units) = Ctx::new(&d).saved(0, 10_000);
        let names = |i: usize| list[i].names.iter().map(String::as_str).collect::<Vec<_>>();
        assert_eq!(list.len(), 2, "{list:?}");
        assert_eq!(names(0), ["caja.py", "20", "python3", "cobros.service", "21", "22"]);
        assert_eq!(names(1), ["web", "10", "nginx"]);
        assert_eq!(units.iter().map(|u| u.names[0].as_str()).collect::<Vec<_>>(), ["roto.service"], "cobros ya está en la lista");
        assert!(units[0].report.symptom.is_some());
    }

    #[test]
    fn el_puerto_de_otro_contenedor_no_estorba() {
        let l = |pid, ns| Event { t: 2000, pid, k: Kind::Listen { port: 80, addr: "0.0.0.0".into(), open: true, ns } };
        let v = vec![ex(1000, 10, 1, "/usr/bin/servidor"), ex(1000, 20, 1, "/usr/bin/encaja"), l(10, 1), l(20, 2), ex(3000, 30, 1, "/usr/bin/miapp"),
            Event { t: 3100, pid: 30, k: Kind::Err { errno: 98, call: "bind".into(), comm: "miapp".into(), count: 1, arg: ":80".into(), ns: 1 } }, exit(3200, 30, 1, 0)];
        assert_eq!(run(v, "miapp").best.unwrap().culprit, "servidor");
    }

    #[test]
    fn corte_de_luz() {
        let st = |t, b: &str| Event { t, pid: 1, k: Kind::Start { version: String::new(), host: String::new(), kernel: String::new(), boot: b.into(), ebpf: true } };
        let d = Data { events: vec![st(0, "a"), ex(1000, 10, 1, "/usr/bin/miapp"), st(100_000, "b")], ..Default::default() };
        let r = Ctx::new(&d).why(None, None, 0, 200_000);
        assert_eq!(r.best.unwrap().cause, "power_loss");
        // Un reinicio ordenado, y a los dos minutos un corte: el `reboot` no explica el segundo.
        let d = Data { events: vec![st(0, "a"), ex(50_000, 10, 1, "/sbin/reboot"), st(60_000, "b"), ex(70_000, 11, 1, "/usr/bin/miapp"), st(120_000, "c")], ..Default::default() };
        let v: Vec<_> = Ctx::new(&d).incidents(0, 200_000).into_iter().map(|r| r.best.unwrap().cause).collect();
        assert_eq!(v, ["reboot", "power_loss"]);
    }
}
