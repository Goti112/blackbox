//! Logs: journal de systemd, kernel (/dev/kmsg) y archivos.
//! Se guarda lo que ayuda a explicar una avería, no todo el log.
use crate::model::{Event, Kind};
use crate::util::{clean, clip, now_ms};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::mpsc::SyncSender;
use std::time::Duration;

const HINTS: [&str; 42] = [
    "error", "fail", "fatal", "panic", "denied", "refused", "exception", "traceback", "critical", "emerg", "alert",
    "no space", "timeout", "timed out", "unable", "cannot", "can't", "could not", "couldn't", "not found", "no such",
    "abort", "killed", "segfault", "corrupt", "invalid", "unknown", "unexpected", "too many", "unreachable", "expired",
    "in use", "read-only", "exhaust", "exceed", "undefined", "missing", "not permitted", "resolution", "resolve", "crash", "warn",
];
pub fn relevant(m: &str) -> bool {
    let l = m.to_ascii_lowercase();
    HINTS.iter().any(|h| l.contains(h))
}

/// Tope por origen: un programa en bucle no puede llenar la grabación.
#[derive(Default)]
struct Limiter { win: HashMap<String, (i64, u32)> }
impl Limiter {
    fn ok(&mut self, src: &str, now: i64) -> bool {
        if self.win.len() > 1000 {
            self.win.clear();
        }
        let w = self.win.entry(src.to_string()).or_insert((now, 0));
        if now - w.0 > 10_000 || now < w.0 {
            *w = (now, 0);
        }
        w.1 += 1;
        w.1 <= 100
    }
}

fn log(t: i64, pid: u32, src: &str, prio: u8, msg: &str) -> Event {
    Event { t, pid, k: Kind::Log { src: src.into(), prio, msg: clip(&crate::redact::line(&clean(msg)), 500) } }
}

/// Mensajes de systemd, por identificador: no dependen del idioma ni la versión.
fn unit_state(id: &str) -> Option<&'static str> {
    Some(match id {
        "7d4958e842da4a758f6c1cdc7b36dcc5" => "starting",
        "39f53479d3a045ac8e11786248231fbf" => "started",
        "be02cf6855d2428ba40df7e9d022f03d" => "start_failed",
        "de5b426a63be47a7b6ac3eaac82e2f6f" => "stopping",
        "9d1aaa27d60140bd96365438aad20286" => "stopped",
        "d9b373ed55a64feb8242e02dbe79a49c" => "failed",
        "98e322203f7a4ed290d09fe03c09fe15" => "exited",
        "5eb03494b6584870a536b337290809b3" => "restarting",
        "7ad2d189f7e94e70a38c781354912448" => "succeeded",
        "fe6faa94e7774663a0da52717891d8ef" => "oom",
        _ => return None,
    })
}

const UNIT_DIRS: [&str; 11] = [
    "/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
    "/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient",
    "/run/systemd/generator", "/run/systemd/generator.early", "/run/systemd/generator.late",
];

/// ¿Existe en el sistema? De `postgresql@16-main.service` solo está `postgresql@.service`.
fn system_unit(dirs: &[&str], unit: &str) -> bool {
    let template = unit.split_once('@').and_then(|(n, i)| Some(format!("{n}@.{}", i.rsplit_once('.')?.1)));
    !unit.contains('/') && dirs.iter().any(|d| {
        let d = std::path::Path::new(d);
        d.join(unit).exists() || template.as_ref().is_some_and(|t| d.join(t).exists())
    })
}

pub fn parse_journal(line: &str) -> Vec<Event> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { return vec![] };
    let s = |k: &str| match &v[k] {
        serde_json::Value::String(s) => s.clone(),
        // journalctl da un array de bytes si el mensaje no es UTF-8 limpio.
        serde_json::Value::Array(a) => String::from_utf8_lossy(&a.iter().filter_map(|x| x.as_u64().map(|b| b as u8)).collect::<Vec<_>>()).into_owned(),
        _ => String::new(),
    };
    if s("_TRANSPORT") == "kernel" {
        return vec![]; // ya llega por /dev/kmsg
    }
    let t = s("__REALTIME_TIMESTAMP").parse::<i64>().map_or_else(|_| now_ms(), |u| u / 1000);
    let (msg, prio) = (s("MESSAGE"), s("PRIORITY").parse().unwrap_or(6u8));
    // Los campos con «_» los pone journald; los demás los escribe quien manda el
    // mensaje, y cualquiera puede poner UNIT, USER_UNIT o MESSAGE_ID.
    let pid1 = s("_PID") == "1";
    let user_manager = s("_EXE").ends_with("/systemd/systemd") && s("_SYSTEMD_UNIT").starts_with("user@");
    if pid1 || user_manager {
        let unit = if pid1 { s("UNIT") } else { s("USER_UNIT") };
        // Un usuario puede llamar «nginx.service» a un servicio suyo.
        if !pid1 && system_unit(&UNIT_DIRS, &unit) {
            return vec![];
        }
        if let (Some(st), false) = (unit_state(&s("MESSAGE_ID")), unit.is_empty()) {
            let result = [s("UNIT_RESULT"), s("JOB_RESULT")].into_iter().find(|r| !r.is_empty()).unwrap_or_default();
            let status = if s("EXIT_STATUS").is_empty() { String::new() } else { format!("{} {}", s("EXIT_CODE"), s("EXIT_STATUS")) };
            let detail = [result, status].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
            return vec![Event { t, pid: 0, k: Kind::Unit { unit, state: st.into(), detail } }];
        }
    }
    if prio > 4 && !relevant(&msg) {
        return vec![];
    }
    let trusted = [if pid1 { s("UNIT") } else { String::new() }, s("_SYSTEMD_UNIT")].into_iter().find(|x| !x.is_empty());
    let src = trusted.unwrap_or_else(|| {
        let x = [s("SYSLOG_IDENTIFIER"), s("_COMM")].into_iter().find(|x| !x.is_empty()).unwrap_or_default();
        // Que nadie firme como el kernel, un servicio, un contenedor o un archivo de log.
        let posing = matches!(x.as_str(), "kernel" | "systemd") || x.contains(['/', ':']) || x.ends_with(".service");
        if posing { format!("journal:{x}") } else { x }
    });
    vec![log(t, s("_PID").parse().unwrap_or(0), &src, prio, &msg)]
}

/// Devuelve `false` si aquí no hay journal que seguir.
pub fn journal(tx: SyncSender<Event>) -> bool {
    if !std::path::Path::new("/run/systemd/system").exists() {
        return false;
    }
    std::thread::spawn(move || loop {
        let child = std::process::Command::new("journalctl")
            .args(["-f", "-n", "0", "-o", "json", "--no-pager"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn();
        if let Ok(mut c) = child {
            let mut lim = Limiter::default();
            let mut r = BufReader::new(c.stdout.take().unwrap());
            let mut buf = vec![];
            while r.read_until(b'\n', &mut buf).is_ok_and(|n| n > 0) {
                for e in parse_journal(&String::from_utf8_lossy(&buf)) {
                    let ok = match &e.k { Kind::Log { src, .. } => lim.ok(src, e.t), _ => true };
                    if ok && tx.send(e).is_err() {
                        let _ = c.kill();
                        return;
                    }
                }
                buf.clear();
            }
            let _ = c.kill();
            let _ = c.wait();
        }
        std::thread::sleep(Duration::from_secs(5));
    });
    true
}

pub fn kernel(tx: SyncSender<Event>) -> bool {
    let Ok(mut f) = File::open("/dev/kmsg") else { return false };
    if f.seek(SeekFrom::End(0)).is_err() {
        return false;
    }
    std::thread::spawn(move || {
        let mut lim = Limiter::default();
        let mut b = [0u8; 8192];
        loop {
            match f.read(&mut b) {
                Ok(n) if n > 0 => {
                    let s = String::from_utf8_lossy(&b[..n]);
                    let Some((head, msg)) = s.split_once(';') else { continue };
                    let msg = msg.lines().next().unwrap_or("");
                    let prio = head.split(',').next().and_then(|p| p.parse::<u32>().ok()).unwrap_or(6);
                    // Lo que un usuario escriba en /dev/kmsg no es del kernel.
                    let src = if prio >> 3 == 0 { "kernel" } else { "kmsg" };
                    let keep = prio & 7 <= 4 || relevant(msg) || msg.contains("oom") || msg.contains("Link is");
                    if keep && lim.ok(src, now_ms()) && tx.send(log(now_ms(), 0, src, (prio & 7) as u8, msg)).is_err() {
                        return;
                    }
                }
                Err(e) if e.raw_os_error() == Some(libc::EPIPE) => {} // nos adelantaron: seguir
                _ => std::thread::sleep(Duration::from_secs(1)),
            }
        }
    });
    true
}

struct Tail { f: File, ino: u64, pos: u64, part: Vec<u8> }

/// `*` solo en el último o penúltimo tramo: suficiente y sin dependencias.
fn expand(pat: &str) -> Vec<PathBuf> {
    let mut cur = vec![PathBuf::from("/")];
    for part in pat.split('/').filter(|p| !p.is_empty()) {
        let mut next = vec![];
        for d in cur {
            match part.split_once('*') {
                None => next.push(d.join(part)),
                Some((a, z)) => {
                    let e = fs::read_dir(&d).into_iter().flatten().flatten();
                    next.extend(e.filter(|e| e.file_name().to_str().is_some_and(|n| n.len() >= a.len() + z.len() && n.starts_with(a) && n.ends_with(z))).map(|e| e.path()));
                }
            }
        }
        cur = next;
    }
    cur.retain(|p| p.is_file());
    cur.truncate(200);
    cur
}

pub fn files(patterns: Vec<String>, tx: SyncSender<Event>) {
    std::thread::spawn(move || {
        let mut tails: HashMap<PathBuf, Tail> = HashMap::new();
        let mut lim = Limiter::default();
        let mut round = 0u32;
        loop {
            if round.is_multiple_of(10) {
                for p in patterns.iter().flat_map(|p| expand(p)) {
                    let Ok(m) = fs::metadata(&p) else { continue };
                    if tails.get(&p).is_some_and(|t| t.ino == m.ino()) {
                        continue;
                    }
                    // Al arrancar se empieza por el final; los nuevos o rotados, por el principio.
                    let pos = if round == 0 { m.len() } else { 0 };
                    if let Ok(f) = File::open(&p) {
                        tails.insert(p, Tail { f, ino: m.ino(), pos, part: vec![] });
                    }
                }
            }
            for (p, t) in &mut tails {
                let len = t.f.metadata().map_or(0, |m| m.len());
                if len < t.pos {
                    (t.pos, t.part) = (0, vec![]);
                }
                if len == t.pos || t.f.seek(SeekFrom::Start(t.pos)).is_err() {
                    continue;
                }
                let mut b = vec![];
                t.pos += (&mut t.f).take(1 << 20).read_to_end(&mut b).unwrap_or(0) as u64;
                t.part.extend(b);
                let end = t.part.iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1);
                let lines: Vec<u8> = t.part.drain(..end).collect();
                if t.part.len() > 64 << 10 {
                    t.part.clear();
                }
                let src = p.to_string_lossy();
                for l in String::from_utf8_lossy(&lines).lines().filter(|l| relevant(l)) {
                    if lim.ok(&src, now_ms()) && tx.send(log(now_ms(), 0, &src, 4, l)).is_err() {
                        return;
                    }
                }
            }
            round += 1;
            std::thread::sleep(Duration::from_millis(300));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unidades_del_sistema() {
        let d = std::env::temp_dir().join(format!("bbx-unidades-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        for f in ["nginx.service", "postgresql@.service"] {
            std::fs::write(d.join(f), "").unwrap();
        }
        let is = |u: &str| system_unit(&[d.to_str().unwrap()], u);
        assert!(is("nginx.service") && is("postgresql@16-main.service") && is("postgresql@16.2.service"));
        assert!(!is("mio.service") && !is("mio@1.service") && !is("postgresql@1.timer") && !is("../nginx.service"));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn journal_json() {
        let l = r#"{"_PID":"1","UNIT":"nginx.service","MESSAGE_ID":"98e322203f7a4ed290d09fe03c09fe15","EXIT_CODE":"exited","EXIT_STATUS":"1","MESSAGE":"x","__REALTIME_TIMESTAMP":"1700000000123456","PRIORITY":"5"}"#;
        let e = parse_journal(l);
        assert_eq!(e[0].t, 1_700_000_000_123);
        assert_eq!(e[0].k, Kind::Unit { unit: "nginx.service".into(), state: "exited".into(), detail: "exited 1".into() });
        // Un usuario no puede hacerse pasar por systemd copiando el MESSAGE_ID.
        let fake = l.replace("\"_PID\":\"1\"", "\"_PID\":\"99\"");
        assert!(parse_journal(&fake).iter().all(|e| !matches!(e.k, Kind::Unit { .. })));
        // Tampoco añadiendo USER_UNIT, ni firmando como el kernel.
        let fake = fake.replacen('{', "{\"USER_UNIT\":\"x\",\"_SYSTEMD_UNIT\":\"user@1000.service\",\"_EXE\":\"/tmp/x\",", 1);
        assert!(parse_journal(&fake).iter().all(|e| !matches!(e.k, Kind::Unit { .. })));
        let src = |l: &str| match &parse_journal(l)[0].k { Kind::Log { src, .. } => src.clone(), k => panic!("{k:?}") };
        assert_eq!(src(r#"{"MESSAGE":"Out of memory: Killed process 5","UNIT":"kernel","_SYSTEMD_UNIT":"session-3.scope","_PID":"99"}"#), "session-3.scope");
        assert_eq!(src(r#"{"MESSAGE":"error","SYSLOG_IDENTIFIER":"kernel","_PID":"99"}"#), "journal:kernel");
        let own = r#"{"_PID":"99","USER_UNIT":"mia.service","_EXE":"/usr/lib/systemd/systemd","_SYSTEMD_UNIT":"user@1000.service","MESSAGE_ID":"d9b373ed55a64feb8242e02dbe79a49c","MESSAGE":"x"}"#;
        assert!(matches!(&parse_journal(own)[0].k, Kind::Unit { unit, .. } if unit == "mia.service"));
        let b = r#"{"MESSAGE":[101,114,114,111,114,255],"PRIORITY":"6","_COMM":"app","_PID":"5"}"#;
        assert!(matches!(&parse_journal(b)[0].k, Kind::Log { src, msg, .. } if src == "app" && msg.starts_with("error")));
        assert!(parse_journal(r#"{"MESSAGE":"todo bien","PRIORITY":"6"}"#).is_empty());
        assert!(parse_journal("basura").is_empty());
    }
}
