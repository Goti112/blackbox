//! Órdenes de terminal.
use crate::analyze::{self, Confidence, Ctx, Report};
use crate::model::*;
use crate::store::{self, Data, Limits};
use crate::tr;
use crate::util::*;
use crate::world::{listeners_at, World};
use clap::{Args, Parser, Subcommand};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "blackbox", version, about = "Caja negra para servidores Linux: rebobina y averigua qué pasó")]
struct Cli {
    /// Directorio de la grabación
    #[arg(long, global = true, env = "BLACKBOX_DIR", default_value = "/var/lib/blackbox")]
    dir: PathBuf,
    /// Idioma: es o en (por defecto, el del sistema)
    #[arg(long, global = true)]
    lang: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct Range {
    /// Desde: 03:12, "ayer 18:22", "2026-01-31 03:12", -2h
    #[arg(long, allow_hyphen_values = true)]
    since: Option<String>,
    /// Hasta (mismo formato)
    #[arg(long, allow_hyphen_values = true)]
    until: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Graba lo que pasa en la máquina (normalmente, como servicio)
    Record {
        /// Milisegundos entre muestras
        #[arg(long, default_value_t = 2000, value_parser = clap::value_parser!(i64).range(200..=60_000))]
        interval: i64,
        /// Espacio máximo de la grabación
        #[arg(long, default_value = "1G", value_parser = parse_size)]
        max_size: u64,
        /// Antigüedad máxima
        #[arg(long, default_value = "14d", value_parser = parse_dur)]
        max_age: i64,
        /// Directorio adicional donde vigilar cambios (repetible)
        #[arg(long)]
        watch: Vec<PathBuf>,
        /// Archivo de log adicional; admite * (repetible)
        #[arg(long)]
        log: Vec<String>,
        /// No usar sondas del kernel
        #[arg(long)]
        no_ebpf: bool,
        #[arg(long, short)]
        quiet: bool,
    },
    /// Explica por qué falló algo
    Why {
        /// Servicio, programa, contenedor o PID. Sin nada: la última avería
        target: Option<String>,
        /// Cuándo, aproximadamente
        #[arg(long, allow_hyphen_values = true)]
        at: Option<String>,
        /// Cuánto rebobinar para buscar la causa
        #[arg(long, default_value = "24h", value_parser = parse_dur)]
        lookback: i64,
        #[arg(long)]
        json: bool,
    },
    /// Lista las averías de un periodo
    Incidents {
        #[command(flatten)]
        range: Range,
        #[arg(long)]
        json: bool,
    },
    /// Muestra la máquina tal como estaba en un instante
    At {
        #[arg(allow_hyphen_values = true)]
        time: String,
        /// Procesos que mostrar
        #[arg(long, default_value_t = 15)]
        top: usize,
        #[arg(long)]
        json: bool,
    },
    /// Línea de tiempo de lo ocurrido
    Events {
        #[command(flatten)]
        range: Range,
        /// Solo lo que contenga este texto
        #[arg(long, short)]
        grep: Option<String>,
        /// Tipos: exec,exit,signal,oom,listen,conn_fail,err,write,file,unit,log,link…
        #[arg(long, short, value_delimiter = ',')]
        kind: Vec<String>,
        /// Incluye los procesos que acaban bien
        #[arg(long, short)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Abre la línea de tiempo en el navegador
    Web {
        /// Dirección y puerto
        #[arg(long, default_value = "127.0.0.1:7070")]
        listen: String,
        /// Token fijo (por defecto, uno nuevo cada vez)
        #[arg(long, env = "BLACKBOX_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// Guarda un periodo en un único HTML, para compartir un post-mortem
    Report {
        out: PathBuf,
        #[command(flatten)]
        range: Range,
    },
    /// Instala blackbox como servicio de systemd y empieza a grabar
    Install,
    /// Quita el servicio
    Uninstall {
        /// Borra también lo grabado
        #[arg(long)]
        purge: bool,
    },
    /// Estado de la grabación
    Status,
    /// Copia un periodo a otro directorio, para analizarlo en otra máquina
    Export {
        out: PathBuf,
        #[command(flatten)]
        range: Range,
    },
}

pub fn main() -> Result<(), String> {
    let cli = Cli::parse();
    set_lang(cli.lang.as_deref());
    let dir = cli.dir;
    match cli.cmd {
        Cmd::Record { interval, max_size, max_age, watch, log, no_ebpf, quiet } => crate::recorder::run(crate::recorder::Config {
            dir, interval_ms: interval, watch, logs: log, no_ebpf, quiet,
            limits: Limits { max_bytes: max_size, max_age_ms: max_age, ..Default::default() },
        }),
        Cmd::Why { target, at, lookback, json } => {
            let now = now_ms();
            let at = at.map(|s| parse_time(&s, now)).transpose()?;
            let to = at.map_or(now, |t| t + 5 * 60_000);
            let from = to - lookback;
            let d = read(&dir, from, to, &analyze::wants)?;
            let r = Ctx::new(&d).why(target.as_deref(), at, from, to);
            if json { print_json(&r) } else { print_report(&r); Ok(()) }
        }
        Cmd::Incidents { range, json } => {
            let (a, b) = resolve(&range, 86_400_000)?;
            let d = read(&dir, a - 3_600_000, b, &analyze::wants)?;
            let v = Ctx::new(&d).incidents(a, b);
            if json {
                return print_json(&v);
            }
            if v.is_empty() {
                println!("{}", tr!("Ninguna avería en ese periodo.", "No failures in that period."));
            }
            for r in &v {
                let s = r.symptom.as_ref().unwrap();
                println!("{}  {}", dim(&fmt_rel_day(s.t, b)), bold(&clean(&s.text)));
                println!("          → {}", r.best.as_ref().map_or_else(|| tr!("causa desconocida", "unknown cause"), |f| format!("{} {}", clean(&f.title), dim(&format!("({})", conf(r.confidence))))));
            }
            Ok(())
        }
        Cmd::At { time, top, json } => at(&dir, parse_time(&time, now_ms())?, top, json),
        Cmd::Events { range, grep, kind, all, json } => {
            let (a, b) = resolve(&range, 3_600_000)?;
            let d = read(&dir, a, b, &|_| false)?;
            let w = World::build(&d);
            let g = grep.map(|g| g.to_lowercase());
            let mut shown = 0;
            for e in d.events.iter().filter(|e| e.t >= a && !matches!(e.k, Kind::Snapshot { .. } | Kind::Users { .. })) {
                let v = serde_json::to_value(e).map_err(|e| e.to_string())?;
                let k = v["k"].as_str().unwrap_or("");
                if !kind.is_empty() && !kind.iter().any(|x| x == k) {
                    continue;
                }
                if kind.is_empty() && !all && boring(e, &w) {
                    continue;
                }
                let text = describe(e, &w);
                if g.as_ref().is_some_and(|g| !text.to_lowercase().contains(g)) {
                    continue;
                }
                shown += 1;
                if json { println!("{}", clean_json(&v.to_string())) } else { println!("{}  {:<9} {}", dim(&fmt_rel_day(e.t, b)), k, text) }
            }
            if shown == 0 && !json {
                println!("{}", tr!("Nada que mostrar entre {} y {}. Con --all salen también los procesos que acaban bien.", "Nothing to show between {} and {}. Use --all to include processes that ended well.", fmt_full(a), fmt_full(b)));
            }
            Ok(())
        }
        Cmd::Web { listen, token } => crate::web::serve(dir, &listen, token),
        Cmd::Report { out, range } => {
            let (a, b) = resolve(&range, 3_600_000)?;
            crate::web::report(&dir, &out, a, b)?;
            if out.starts_with("/dev") || out.starts_with("/proc") {
                return Ok(()); // el informe va a otro programa: los permisos no son cosa nuestra
            }
            let o = out.display();
            println!("{}", tr!("{o} listo. Contiene órdenes, rutas y logs: revísalo antes de compartirlo. Solo puede leerlo su dueño.", "{o} ready. It contains commands, paths and logs: review it before sharing. Only its owner can read it."));
            Ok(())
        }
        Cmd::Install => crate::install::install(),
        Cmd::Uninstall { purge } => crate::install::uninstall(purge),
        Cmd::Status => status(&dir),
        Cmd::Export { out, range } => {
            let (a, b) = resolve(&range, 3_600_000)?;
            let n = store::export(&dir, &out, a, b).map_err(|e| format!("{}: {e}", out.display()))?;
            let o = out.display();
            println!("{}", tr!("{n} eventos exportados. Para analizarlos: blackbox --dir {o} incidents", "{n} events exported. To analyze: blackbox --dir {o} incidents"));
            Ok(())
        }
    }
}

fn print_json<T: serde::Serialize>(v: &T) -> Result<(), String> {
    println!("{}", clean_json(&serde_json::to_string_pretty(v).map_err(|e| e.to_string())?));
    Ok(())
}

fn read(dir: &Path, a: i64, b: i64, want: &(dyn Fn(&str) -> bool + Sync)) -> Result<Data, String> {
    let d = store::load(dir, a, b, want).map_err(|e| {
        let p = dir.display();
        match e.kind() {
            std::io::ErrorKind::NotFound => tr!("no hay grabación en {p}. Empieza con: sudo blackbox record", "no recording at {p}. Start with: sudo blackbox record"),
            std::io::ErrorKind::PermissionDenied => tr!("sin permiso para leer {p}: prueba con sudo", "no permission to read {p}: try sudo"),
            _ => format!("{p}: {e}"),
        }
    })?;
    if d.corrupt > 0 {
        eprintln!("{}", tr!("aviso: {} bloques dañados se han omitido", "warning: {} damaged blocks were skipped", d.corrupt));
    }
    Ok(d)
}

fn resolve(r: &Range, default: i64) -> Result<(i64, i64), String> {
    let now = now_ms();
    let b = r.until.as_deref().map_or(Ok(now), |s| parse_time(s, now))?;
    let a = r.since.as_deref().map_or(Ok(b - default), |s| parse_time(s, now))?;
    if a > b {
        return Err(tr!("el inicio es posterior al final", "the start is after the end"));
    }
    Ok((a, b))
}

fn style(code: &str, s: &str) -> String {
    if std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
}
fn dim(s: &str) -> String { style("2", s) }
fn bold(s: &str) -> String { style("1", s) }

fn conf(c: Option<Confidence>) -> String {
    match c {
        Some(Confidence::High) => tr!("confianza alta", "high confidence"),
        Some(Confidence::Medium) => tr!("confianza media", "medium confidence"),
        Some(Confidence::Low) => tr!("confianza baja: solo una hipótesis", "low confidence: just a hypothesis"),
        None => tr!("sin causa clara", "no clear cause"),
    }
}

fn print_report(r: &Report) {
    if let Some(s) = &r.symptom {
        println!("\n{}  {}", dim(&fmt_full(s.t)), bold(&clean(&s.text)));
        if let Some(b) = &r.best {
            for st in &b.steps {
                let when = fmt_rel_day(st.t, s.t);
                for (i, l) in clean_lines(&st.text).lines().enumerate() {
                    let l = match l.trim_start().chars().next() {
                        Some('+') if i > 0 => style("32", l),
                        Some('-') if i > 0 => style("31", l),
                        _ => l.to_string(),
                    };
                    println!("{}  {l}", if i == 0 { dim(&format!("{when:>19}")) } else { " ".repeat(19) });
                }
            }
            let c = match r.confidence { Some(Confidence::High) => "1;32", Some(Confidence::Medium) => "1;33", _ => "1;31" };
            println!("\n{} {}\n{}", style(c, &tr!("Causa probable:", "Probable cause:")), bold(&clean(&b.title)), dim(&format!("({})", conf(r.confidence))));
        }
        if !r.context.is_empty() {
            println!("\n{} {}", dim(&tr!("En ese momento:", "At that moment:")), clean(&r.context.join(" · ")));
        }
    }
    for n in &r.notes {
        println!("\n{}", clean_lines(n));
    }
    if !r.others.is_empty() {
        println!("\n{}", dim(&tr!("También es posible:", "Also possible:")));
        for o in &r.others {
            println!("  · {}", clean(&o.title));
        }
    }
    println!();
}

pub fn boring(e: &Event, w: &World) -> bool {
    match &e.k {
        Kind::Exec { .. } | Kind::Write { .. } => true,
        Kind::Exit { code, sig, known, .. } => {
            (*code == 0 && *sig == 0) || !known || *sig == 13 || w.get(e.pid, e.t).is_some_and(|l| e.t - l.p.start < 1000 && *sig == 0)
        }
        _ => false,
    }
}

/// Un evento en una línea legible. Rutas, nombres y contenidos los pudo escribir
/// cualquiera: aquí se les quita lo que una terminal obedecería.
pub fn describe(e: &Event, w: &World) -> String { clean(&describe_raw(e, w)) }

fn describe_raw(e: &Event, w: &World) -> String {
    let name = |pid: u32| w.get(pid, e.t).map_or_else(|| format!("pid {pid}"), |l| format!("{}[{pid}]", analyze::label(&l.p)));
    let n = name(e.pid);
    match &e.k {
        Kind::Start { host, kernel, ebpf, .. } => tr!("empieza la grabación en {host} (Linux {kernel}, eBPF: {ebpf})", "recording starts on {host} (Linux {kernel}, eBPF: {ebpf})"),
        Kind::Stop => tr!("termina la grabación", "recording stops"),
        Kind::Users { names } => format!("{} usuarios", names.len()),
        Kind::Snapshot { procs, .. } => format!("{} procesos", procs.len()),
        Kind::Exec { p } => format!("{n} {} ({})", clip(&p.cmd, 160), user_name(p.login.unwrap_or(p.uid))),
        Kind::Exit { code, sig, known, last_open, .. } => {
            let mut s = if *sig != 0 { format!("{n} {}", sig_name(*sig)) } else if !known { tr!("{n} desaparece", "{n} disappears") } else { tr!("{n} código {code}", "{n} code {code}") };
            if let Some((p, _)) = last_open {
                s += &tr!(" (no pudo abrir {p})", " (could not open {p})");
            }
            s
        }
        Kind::Signal { sig, from, kernel, .. } => { let (s, f) = (sig_name(*sig), if *kernel { "kernel".into() } else { name(*from) }); format!("{f} → {n}: {s}") }
        Kind::Oom { comm, .. } => tr!("sin memoria: el kernel mata a {comm}[{}]", "out of memory: kernel kills {comm}[{}]", e.pid),
        Kind::Listen { port, addr, open, .. } => if *open { tr!("{n} escucha en {addr}:{port}", "{n} listens on {addr}:{port}") } else { tr!("{n} deja de escuchar en {addr}:{port}", "{n} stops listening on {addr}:{port}") },
        Kind::ConnFail { port, addr, .. } => tr!("{n} no conecta con {addr}:{port}", "{n} cannot connect to {addr}:{port}"),
        Kind::Err { errno, call, count, arg, .. } => format!("{n} {call} {arg}: {} ×{count}", std::io::Error::from_raw_os_error(*errno)),
        Kind::Write { mount, bytes, creates, file, .. } => { let b = fmt_bytes(*bytes as i64); tr!("{n} escribe {b} en {mount} ({creates} archivos nuevos) {file}", "{n} writes {b} to {mount} ({creates} new files) {file}") }
        Kind::File { path, op, by, diff, .. } => format!("{path} {op:?}{} {}", if by.is_empty() { String::new() } else { format!(" [{by}]") }, clip(&diff.replace('\n', " ⏎ "), 160)),
        Kind::Unit { unit, state, detail } => format!("{unit} {state} {detail}"),
        Kind::Log { src, msg, .. } => format!("{src}: {msg}"),
        Kind::Link { iface, up } => format!("{iface} {}", if *up { "up" } else { "down" }),
        Kind::Clock { delta } => tr!("el reloj salta {} ms", "clock jumps {} ms", delta),
        Kind::Dropped { n } => tr!("{n} eventos perdidos", "{n} events lost"),
    }
}

/// Foto de la máquina en `t`, para la terminal y para la web.
pub fn state_at(d: &Data, t: i64, top: usize) -> serde_json::Value {
    let w = World::build(d);
    let g = |n: &str| d.at(n, t);
    let mut procs: Vec<_> = w.alive(t).map(|l| {
        let v = |k: &str| g(&format!("p.{}.{k}", l.p.pid)).unwrap_or(0);
        (v("cpu"), v("rss"), l)
    }).collect();
    let total = procs.len();
    procs.sort_by_key(|p| std::cmp::Reverse((p.0, p.1)));
    // Los primeros por CPU y los primeros por memoria.
    let mut keep: Vec<usize> = (0..procs.len().min(top)).collect();
    let mut by_mem: Vec<usize> = (0..procs.len()).collect();
    by_mem.sort_by_key(|i| std::cmp::Reverse(procs[*i].1));
    keep.extend(by_mem.into_iter().take(top / 2));
    keep.sort_unstable();
    keep.dedup();
    let list: Vec<_> = keep.into_iter().map(|i| {
        let (c, r, l) = &procs[i];
        serde_json::json!({"pid": l.p.pid, "ppid": l.p.ppid, "name": analyze::label(&l.p), "cmd": l.p.cmd, "user": user_name(l.p.uid), "unit": l.p.unit, "cpu": *c as f64 / 100.0, "rss": r, "start": l.p.start})
    }).collect();
    let sys: serde_json::Map<_, _> = d.series.keys().filter(|k| !k.starts_with("p.")).filter_map(|k| Some((k.clone(), g(k)?.into()))).collect();
    let tick = d.series.get("tick").and_then(|s| s[..s.partition_point(|p| p.0 <= t)].last()).map(|p| p.0);
    serde_json::json!({"t": t, "sampled": tick, "procs": list, "total": total, "sys": sys, "listeners": listeners_at(d, t)})
}

fn at(dir: &Path, t: i64, top: usize, json: bool) -> Result<(), String> {
    let d = read(dir, store::state_from(dir, t).unwrap_or(t), t, &|_| true)?;
    let s = state_at(&d, t, top);
    if json {
        return print_json(&s);
    }
    let Some(tick) = s["sampled"].as_i64() else { return Err(tr!("no hay grabación de ese momento", "nothing recorded at that time")) };
    println!("\n{}", bold(&fmt_full(t)));
    if t - tick > 70_000 {
        let w = fmt_full(tick);
        println!("{}", tr!("Ojo: entonces no se grababa. Último dato: {w}", "Note: not recording then. Last data: {w}"));
    }
    let g = |k: &str| s["sys"][k].as_i64();
    if let (Some(u), Some(k)) = (g("cpu.user"), g("cpu.sys")) {
        println!("CPU {} %  ·  load {:.2}", (u + k) / 100, g("load").unwrap_or(0) as f64 / 100.0);
    }
    if let (Some(a), Some(tot)) = (g("mem.avail"), g("mem.total")) {
        println!("{}", tr!("Memoria {} de {}", "Memory {} of {}", fmt_bytes(tot - a), fmt_bytes(tot)));
    }
    for (k, v) in s["sys"].as_object().unwrap() {
        if let Some(m) = k.strip_prefix("fs.").and_then(|k| k.strip_suffix(".avail")) {
            let (tot, av) = (g(&format!("fs.{m}.total")).unwrap_or(1).max(1), v.as_i64().unwrap_or(0));
            let m = clean(m);
            println!("{}", tr!("Disco {m}: {} libres ({} % usado)", "Disk {m}: {} free ({}% used)", fmt_bytes(av), 100 - av * 100 / tot));
        }
    }
    println!("\n{}", dim(&format!("{:>7} {:>6} {:>9}  {:<12} {}", "PID", "CPU%", "MEM", "USER", tr!("PROCESO ({} en total)", "PROCESS ({} total)", s["total"]))));
    for p in s["procs"].as_array().unwrap() {
        println!("{:>7} {:>6.1} {:>9}  {:<12} {}", p["pid"], p["cpu"].as_f64().unwrap_or(0.0), fmt_bytes(p["rss"].as_i64().unwrap_or(0)), clip(&clean(p["user"].as_str().unwrap_or("")), 12), clip(&clean(p["cmd"].as_str().unwrap_or("")), 90));
    }
    let l = s["listeners"].as_array().unwrap();
    if !l.is_empty() {
        println!("\n{}", dim(&tr!("PUERTOS EN ESCUCHA", "LISTENING PORTS")));
        for x in l {
            println!("  {}:{}  {}[{}]", x["addr"].as_str().unwrap_or(""), x["port"], clean(x["comm"].as_str().unwrap_or("")), x["pid"]);
        }
    }
    println!();
    Ok(())
}

fn status(dir: &Path) -> Result<(), String> {
    let i = store::info(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let (Some(a), Some(b)) = (i.t0, i.t1) else { return Err(tr!("la grabación está vacía", "the recording is empty")) };
    let live = store::recording(dir);
    println!("{}", if live { style("32", &tr!("● grabando", "● recording")) } else { style("31", &tr!("○ parado (último dato: {})", "○ stopped (last data: {})", fmt_full(b))) });
    println!("{}", tr!("  desde {} ({})", "  since {} ({})", fmt_full(a), fmt_dur(b - a)));
    println!("{}", tr!("  {} en {} segmentos", "  {} in {} segments", fmt_bytes(i.bytes as i64), i.segments));
    if b - a > 3_600_000 {
        println!("{}", tr!("  ritmo: {}/día", "  rate: {}/day", fmt_bytes((i.bytes as f64 * 86_400_000.0 / (b - a) as f64) as i64)));
    }
    if i.bad > 0 {
        println!("{}", tr!("  {} segmentos dañados", "  {} damaged segments", i.bad));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nada_grabado_controla_la_terminal() {
        let bad = "x\x1b]0;INYECTADO\x07\u{9b}31m";
        let ev = |k| Event { t: 1, pid: 5, k };
        let v = [
            ev(Kind::File { path: format!("/etc/{bad}"), op: FileOp::Write, by: bad.into(), user: None, diff: format!("+{bad}\n-b") }),
            ev(Kind::Exit { comm: bad.into(), code: 1, sig: 0, last_open: Some((bad.into(), 2)), known: true }),
            ev(Kind::Err { errno: 2, call: "open".into(), comm: bad.into(), count: 1, arg: bad.into(), ns: 0 }),
            ev(Kind::Log { src: bad.into(), prio: 3, msg: bad.into() }),
        ];
        for e in &v {
            assert!(!describe(e, &World::default()).chars().any(char::is_control), "{e:?}");
        }
    }
}
