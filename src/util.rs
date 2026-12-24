//! Tiempo, tamaños e idioma. Sin dependencias: solo libc.
use std::sync::OnceLock;

/// Milisegundos desde epoch.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

pub fn mono_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn local(ms: i64) -> libc::tm {
    let s = ms.div_euclid(1000) as _;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&s, &mut tm) };
    tm
}

pub fn fmt_time(ms: i64) -> String {
    let t = local(ms);
    format!("{:02}:{:02}:{:02}", t.tm_hour, t.tm_min, t.tm_sec)
}

pub fn fmt_full(ms: i64) -> String {
    let t = local(ms);
    format!(
        "{:04}-{:02}-{:02} {}",
        t.tm_year + 1900,
        t.tm_mon + 1,
        t.tm_mday,
        fmt_time(ms)
    )
}

/// Hora a secas si es el mismo día que `reference`; si no, con fecha.
pub fn fmt_rel_day(ms: i64, reference: i64) -> String {
    let (a, b) = (local(ms), local(reference));
    if (a.tm_year, a.tm_yday) == (b.tm_year, b.tm_yday) {
        fmt_time(ms)
    } else {
        fmt_full(ms)
    }
}

pub fn fmt_bytes(b: i64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB", "PB"];
    let (mut v, mut u) = (b as f64, 0);
    while v.abs() >= 1024.0 && u < units.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 || v.abs() >= 100.0 {
        format!("{v:.0} {}", units[u])
    } else {
        format!("{v:.1} {}", units[u])
    }
}

pub fn fmt_dur(ms: i64) -> String {
    let s = ms / 1000;
    match s {
        i64::MIN..=0 => format!("{} ms", ms.max(0)),
        1..=119 => format!("{s} s"),
        120..=7199 => format!("{} min", s / 60),
        7200..=172_799 => format!("{} h", s / 3600),
        _ => format!("{} d", s / 86400),
    }
}

/// Duraciones tipo `90s`, `15m`, `6h`, `7d`.
pub fn parse_dur(s: &str) -> Result<i64, String> {
    let s = s.trim();
    let err = || format!("duración no válida: «{s}» (ejemplos: 90s, 15m, 6h, 7d)");
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let n: i64 = s[..split].parse().map_err(|_| err())?;
    let mult = match &s[split..] {
        "ms" => 1,
        "" | "s" => 1000,
        "m" | "min" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return Err(err()),
    };
    n.checked_mul(mult).ok_or_else(err)
}

/// Tamaños tipo `500M`, `2G`.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let u = s.trim().to_ascii_uppercase();
    let u = u.trim_end_matches('B').trim_end_matches('I');
    let split = u.find(|c: char| !c.is_ascii_digit()).unwrap_or(u.len());
    let err = || format!("tamaño no válido: «{s}» (ejemplos: 500M, 2G)");
    let n: u64 = u[..split].parse().map_err(|_| err())?;
    let shift = match u[split..].trim() {
        "" => 0,
        "K" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => return Err(err()),
    };
    n.checked_mul(1 << shift).ok_or_else(err)
}

/// Instantes: `03:12`, `03:12:07`, `ayer 18:22`, `2026-01-31 03:12`, `-15m`,
/// `ahora` o milisegundos epoch. Una hora que hoy aún no ha llegado es de ayer.
pub fn parse_time(s: &str, now: i64) -> Result<i64, String> {
    let raw = s.trim();
    let err = || {
        format!("hora no válida: «{raw}» (ejemplos: 03:12, \"ayer 18:22\", \"2026-01-31 03:12\", -15m)")
    };
    if matches!(raw, "ahora" | "now") {
        return Ok(now);
    }
    if let Some(d) = raw.strip_prefix('-') {
        return Ok(now - parse_dur(d)?);
    }
    if raw.len() >= 12 && raw.bytes().all(|b| b.is_ascii_digit()) {
        return raw.parse().map_err(|_| err());
    }
    let norm = raw.replacen('T', " ", 1);
    let (day, clock) = match norm.rsplit_once(' ') {
        Some((d, c)) => (Some(d.trim()), c),
        None if norm.contains(':') => (None, norm.as_str()),
        None => (Some(norm.as_str()), "00:00"),
    };
    let mut tm = local(now);
    let mut implicit_today = false;
    match day {
        None => implicit_today = true,
        Some("hoy" | "today") => {}
        Some("ayer" | "yesterday") => tm.tm_mday -= 1,
        Some(d) => {
            let p: Vec<i32> = d
                .split('-')
                .map(str::parse)
                .collect::<Result<_, _>>()
                .map_err(|_| err())?;
            let [y, m, dd] = p[..] else { return Err(err()) };
            if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&dd) {
                return Err(err());
            }
            (tm.tm_year, tm.tm_mon, tm.tm_mday) = (y - 1900, m - 1, dd);
        }
    }
    let c: Vec<i32> = clock
        .split(':')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|_| err())?;
    let (h, m, sec) = match c[..] {
        [h, m] => (h, m, 0),
        [h, m, s] => (h, m, s),
        _ => return Err(err()),
    };
    if !(0..24).contains(&h) || !(0..60).contains(&m) || !(0..61).contains(&sec) {
        return Err(err());
    }
    (tm.tm_hour, tm.tm_min, tm.tm_sec, tm.tm_isdst) = (h, m, sec, -1);
    let mut probe = tm;
    let t = unsafe { libc::mktime(&mut probe) } as i64 * 1000;
    if implicit_today && t > now + 60_000 {
        tm.tm_mday -= 1;
        return Ok(unsafe { libc::mktime(&mut tm) } as i64 * 1000);
    }
    Ok(t)
}

static ENGLISH: OnceLock<bool> = OnceLock::new();

pub fn set_lang(lang: Option<&str>) {
    let v = match lang {
        Some(l) => l.starts_with("en"),
        None => ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
            .is_some_and(|v| v.starts_with("en")),
    };
    let _ = ENGLISH.set(v);
}

pub fn english() -> bool {
    *ENGLISH.get().unwrap_or(&false)
}

/// Elige el texto según el idioma: `tr!("hola {x}", "hello {x}")`.
#[macro_export]
macro_rules! tr {
    ($es:literal, $en:literal $(, $($arg:tt)*)?) => {
        if $crate::util::english() { format!($en $(, $($arg)*)?) } else { format!($es $(, $($arg)*)?) }
    };
}

pub fn sig_name(s: i32) -> String {
    let n = match s {
        1 => "HUP", 2 => "INT", 3 => "QUIT", 4 => "ILL", 6 => "ABRT", 7 => "BUS", 8 => "FPE",
        9 => "KILL", 11 => "SEGV", 13 => "PIPE", 15 => "TERM", 19 => "STOP", 31 => "SYS",
        _ => return format!("SIG{s}"),
    };
    format!("SIG{n}")
}

static USERS: std::sync::RwLock<std::collections::BTreeMap<u32, String>> = std::sync::RwLock::new(std::collections::BTreeMap::new());

/// Usuarios de la máquina grabada. Nunca se consultan los de esta: el mismo UID
/// puede ser aquí otra persona.
pub fn learn_users(m: &[(u32, String)]) {
    USERS.write().unwrap_or_else(|e| e.into_inner()).extend(m.iter().cloned());
}

pub fn local_users() -> Vec<(u32, String)> {
    let s = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    s.lines().rev().filter_map(|l| {
        let mut f = l.split(':');
        let name = clean(f.next()?);
        Some((f.nth(1)?.parse().ok()?, name))
    }).collect()
}

pub fn user_name(uid: u32) -> String {
    let known = USERS.read().unwrap_or_else(|e| e.into_inner()).get(&uid).cloned();
    known.unwrap_or_else(|| if uid == 0 { "root".into() } else { format!("uid {uid}") })
}

/// Quita secuencias de control: lo grabado puede venir de cualquiera y acaba en
/// una terminal.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if unsafe_char(c) { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Controles (C0, C1) y marcas que invierten el sentido del texto.
fn unsafe_char(c: char) -> bool { c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') }

/// Como `clean`, pero respeta los saltos de línea y la sangría.
pub fn clean_lines(s: &str) -> String {
    s.chars().map(|c| if c != '\n' && unsafe_char(c) { ' ' } else { c }).collect()
}

/// JSON para la terminal: lo que serde deja pasar (DEL y C1) también se escapa.
pub fn clean_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c != '\n' && unsafe_char(c) { out += &format!("\\u{:04x}", c as u32) } else { out.push(c) }
    }
    out
}

pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn horas() {
        let now = parse_time("2026-05-10 12:00", 0).unwrap();
        assert_eq!(parse_time("-15m", now).unwrap(), now - 900_000);
        assert_eq!(parse_time("11:00", now).unwrap(), now - 3_600_000);
        assert_eq!(parse_time("13:00", now).unwrap(), now - 23 * 3_600_000, "futura: es la de ayer");
        assert_eq!(parse_time("ayer 12:00", now).unwrap(), now - 86_400_000);
        assert_eq!(parse_time("2026-05-10T12:00:05", now).unwrap(), now + 5000);
        for bad in ["", "25:00", "x", "2026-13-01 00:00", "12:61", "-5y", "a b c"] {
            assert!(parse_time(bad, now).is_err(), "{bad}");
        }
    }

    #[test]
    fn tamanos() {
        assert_eq!(parse_size("2G").unwrap(), 2 << 30);
        assert_eq!(parse_size("500MiB").unwrap(), 500 << 20);
        assert!(parse_size("99999999999T").is_err());
        assert_eq!(fmt_bytes(1536), "1.5 KB");
        assert_eq!(parse_dur("7d").unwrap(), 604_800_000);
        assert!(parse_dur("").is_err());
    }

    #[test]
    fn limpieza() {
        assert_eq!(clean("a\x1b[31mb\n"), "a [31mb");
        assert_eq!(clip("áéíóú", 3), "áé…");
        assert_eq!(clean_lines("a\n  +b\x1b]0;x\x07"), "a\n  +b ]0;x ");
        let j = clean_json(&serde_json::to_string("a\u{9b}b\x1b").unwrap());
        assert!(!j.chars().any(char::is_control) && serde_json::from_str::<String>(&j).unwrap() == "a\u{9b}b\x1b");
    }
}
