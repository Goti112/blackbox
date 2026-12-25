//! Servidor web mínimo, solo lectura. Escucha en local y exige un token, que viaja
//! en el fragmento de la URL: nunca llega a logs ni a cabeceras Referer.
use crate::analyze::{self, Ctx};
use crate::model::*;
use crate::store::{self, Data};
use crate::tr;
use crate::util::*;
use crate::world::World;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const HTML: &str = include_str!("web.html");

fn random_hex(n: usize) -> Result<String, String> {
    let mut b = vec![0u8; n];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).map_err(|e| e.to_string())?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

pub fn serve(dir: PathBuf, listen: &str, token: Option<String>) -> Result<(), String> {
    store::info(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let l = TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    let addr = l.local_addr().map_err(|e| e.to_string())?;
    // Una variable de entorno vacía no puede dejar la web sin protección.
    let token: Arc<str> = match token.map(|t| t.trim().to_string()).filter(|t| !t.is_empty()) { Some(t) => t, None => random_hex(16)? }.into();
    println!("{}", tr!("Abre  http://{addr}/#{token}", "Open  http://{addr}/#{token}"));
    if !addr.ip().is_loopback() {
        eprintln!("{}", tr!("Aviso: sin cifrar y accesible desde la red. Mejor un túnel: ssh -L {0}:127.0.0.1:{0} servidor", "Warning: unencrypted and reachable from the network. Prefer a tunnel: ssh -L {0}:127.0.0.1:{0} server", addr.port()));
    }
    let busy = Arc::new(AtomicUsize::new(0));
    for c in l.incoming().flatten() {
        if busy.load(Ordering::Relaxed) >= 32 {
            continue; // se cierra al soltarla
        }
        busy.fetch_add(1, Ordering::Relaxed);
        let (dir, token, b) = (dir.clone(), token.clone(), busy.clone());
        std::thread::spawn(move || {
            struct Guard(Arc<AtomicUsize>);
            impl Drop for Guard { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::Relaxed); } }
            let _g = Guard(b);
            let _ = handle(c, &dir, &token);
        });
    }
    Ok(())
}

fn same(a: &str, b: &str) -> bool {
    !b.is_empty() && a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |x, (p, q)| x | (p ^ q)) == 0
}

fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (vec![], 0);
    while i < b.len() {
        let hex = b.get(i + 1..i + 3).filter(|_| b[i] == b'%').and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
        match hex {
            Some(v) => { out.push(v); i += 3; }
            None => { out.push(if b[i] == b'+' { b' ' } else { b[i] }); i += 1; }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn handle(mut c: TcpStream, dir: &Path, token: &str) -> std::io::Result<()> {
    c.set_read_timeout(Some(Duration::from_secs(10)))?;
    c.set_write_timeout(Some(Duration::from_secs(20)))?;
    let mut r = BufReader::new(c.try_clone()?.take(16 << 10));
    let mut line = String::new();
    r.read_line(&mut line)?;
    let mut given = String::new();
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 || h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("x-token") {
                given = v.trim().into();
            }
        }
    }
    let mut p = line.split(' ');
    let (method, url) = (p.next().unwrap_or(""), p.next().unwrap_or(""));
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    let (status, ctype, body, nonce) = if method != "GET" {
        ("405 Method Not Allowed", "text/plain", "solo GET".to_string(), String::new())
    } else if path == "/" {
        let n = random_hex(12).unwrap_or_default();
        ("200 OK", "text/html", HTML.replace("__NONCE__", &n), n)
    } else if let Some(name) = path.strip_prefix("/api/") {
        if !same(&given, token) {
            ("403 Forbidden", "text/plain", tr!("falta el token: abre la dirección completa que mostró blackbox web", "missing token: open the full address printed by blackbox web"), String::new())
        } else {
            let q: HashMap<String, String> = query.split('&').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.into(), unescape(v))).collect();
            match api(dir, name, &q) {
                Ok(v) => ("200 OK", "application/json", v.to_string(), String::new()),
                Err(e) => ("400 Bad Request", "text/plain", e, String::new()),
            }
        }
    } else {
        ("404 Not Found", "text/plain", "404".into(), String::new())
    };
    write!(c, "HTTP/1.1 {status}\r\nContent-Type: {ctype}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'\r\n\r\n", body.len())?;
    c.write_all(body.as_bytes())
}

/// Leer un periodo puede ocupar cientos de MB: las consultas pesadas van de una en una.
static HEAVY: Mutex<()> = Mutex::new(());

fn api(dir: &Path, name: &str, q: &HashMap<String, String>) -> Result<Value, String> {
    let _turn = (name != "info").then(|| HEAVY.lock().unwrap_or_else(|e| e.into_inner()));
    let num = |k: &str| q.get(k).and_then(|v| v.parse::<i64>().ok()).ok_or_else(|| format!("falta «{k}»"));
    let load = |a: i64, b: i64, w: &(dyn Fn(&str) -> bool + Sync)| store::load(dir, a, b, w).map_err(|e| e.to_string());
    let span = || -> Result<(i64, i64), String> {
        let (a, b) = (num("from")?, num("to")?);
        if a >= b { Err("periodo vacío".into()) } else { Ok((a, b)) }
    };
    match name {
        "info" => info(dir),
        "overview" => {
            let (a, b) = span()?;
            Ok(overview(&load(a, b, &wants)?, a, b, num("n")?.clamp(10, 2000)))
        }
        "incidents" => {
            let (a, b) = span()?;
            let d = load(a - 3_600_000, b, &analyze::wants)?;
            serde_json::to_value(Ctx::new(&d).incidents(a, b)).map_err(|e| e.to_string())
        }
        "at" => {
            let t = num("t")?;
            Ok(crate::cli::state_at(&load(store::state_from(dir, t).unwrap_or(t), t, &|_| true)?, t, 40))
        }
        "events" => {
            let t = num("t")?;
            Ok(around(&load(t - 60_000, t + 30_000, &|_| false)?, t))
        }
        "why" => {
            // Lo que esté mirando la página y, como en la terminal, un día por lo menos.
            let to = num("to").unwrap_or_else(|_| now_ms());
            let from = num("from").unwrap_or(to).min(to - 86_400_000);
            let d = load(from, to, &analyze::wants)?;
            let t = q.get("target").map(String::as_str).filter(|t| !t.is_empty());
            serde_json::to_value(Ctx::new(&d).why(t, None, from, to)).map_err(|e| e.to_string())
        }
        _ => Err("no existe".into()),
    }
}

fn info(dir: &Path) -> Result<Value, String> {
    let i = store::info(dir).map_err(|e| e.to_string())?;
    let (Some(a), Some(b)) = (i.t0, i.t1) else { return Err(tr!("la grabación está vacía", "the recording is empty")) };
    let d = store::load(dir, b - 1, b, &|_| false).map_err(|e| e.to_string())?;
    // El nombre sale de la grabación: puede ser la de otra máquina.
    let host = d.events.iter().rev().find_map(store::host_of).map_or_else(|| old_host(dir), Ok)?;
    Ok(json!({"t0": a, "t1": b, "host": host, "lang": if english() { "en" } else { "es" }}))
}

/// Las grabaciones antiguas solo dicen el nombre al arrancar: hay que buscar ese
/// arranque. Si no está, se dice; el nombre de esta máquina sería otro.
fn old_host(dir: &Path) -> Result<String, String> {
    static KNOWN: Mutex<Option<(PathBuf, String)>> = Mutex::new(None);
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, h)) = known.as_ref().filter(|(d, _)| d == dir) {
        return Ok(h.clone());
    }
    let d = store::load(dir, i64::MIN, i64::MAX, &|_| false).map_err(|e| e.to_string())?;
    let h = d.events.iter().rev().find_map(store::host_of).unwrap_or_else(|| tr!("máquina desconocida", "unknown machine"));
    *known = Some((dir.into(), h.clone()));
    Ok(h)
}

fn wants(n: &str) -> bool {
    n == "tick" || n.starts_with("cpu.") || n.starts_with("mem.") || n.starts_with("fs.") || (n.starts_with("disk.") && n.ends_with(".write")) || (n.starts_with("net.") && !n.ends_with(".err") && !n.starts_with("net.lo."))
}

/// Máximo de cada tramo: un pico corto no puede desaparecer al reducir.
fn overview(d: &Data, a: i64, b: i64, n: i64) -> Value {
    let empty = vec![];
    let tick = d.series.get("tick").unwrap_or(&empty);
    let edge = |i: i64| a + ((b - a) as i128 * i as i128 / n as i128) as i64;
    let bucket = |s: &[(i64, i64)], i: i64| -> Option<i64> {
        let (x, y) = (s.partition_point(|p| p.0 < edge(i)), s.partition_point(|p| p.0 < edge(i + 1)));
        s[x.saturating_sub(1)..y].iter().map(|p| p.1).filter(|v| *v != GONE).max()
    };
    // Hay grabación si hubo una muestra en el tramo o justo antes.
    let live: Vec<bool> = (0..n).map(|i| {
        let k = tick.partition_point(|p| p.0 < edge(i + 1));
        k > 0 && tick[k - 1].0 >= edge(i) - 70_000
    }).collect();
    let line = |f: &dyn Fn(i64) -> Option<f64>| -> Vec<Value> { (0..n).map(|i| if live[i as usize] { f(i).map_or(Value::Null, |v| json!((v * 10.0).round() / 10.0)) } else { Value::Null }).collect() };
    let s = |k: &str| d.series.get(k).map_or(&empty[..], Vec::as_slice);
    // Invertida: el mínimo libre es el máximo usado.
    let used = |total: &str, avail: &str, i: i64| -> Option<f64> {
        let sl = s(avail);
        let (x, y) = (sl.partition_point(|p| p.0 < edge(i)), sl.partition_point(|p| p.0 < edge(i + 1)));
        let neg = sl[x.saturating_sub(1)..y].to_vec();
        let free = neg.iter().map(|p| p.1).filter(|v| *v != GONE).min()? as f64;
        let t = bucket(s(total), i)?.max(1) as f64;
        Some(100.0 * (1.0 - free / t))
    };
    let sum = |pre: &str, i: i64| -> Option<f64> {
        let v: Vec<i64> = d.series.iter().filter(|(k, _)| k.starts_with(pre)).filter_map(|(_, s)| bucket(s, i)).collect();
        (!v.is_empty()).then(|| v.iter().sum::<i64>() as f64)
    };
    let mounts: Vec<&str> = d.series.keys().filter_map(|k| k.strip_prefix("fs.")?.strip_suffix(".avail")).collect();
    let mut changes: Vec<i64> = d.events.iter().filter(|e| e.t >= a && matches!(e.k, Kind::File { .. })).map(|e| e.t).collect();
    changes.dedup_by_key(|t| (*t - a) * n / (b - a).max(1));
    json!({
        "from": a, "to": b,
        "cpu": line(&|i| Some((bucket(s("cpu.user"), i)? + bucket(s("cpu.sys"), i)?).min(10_000) as f64 / 100.0)),
        "mem": line(&|i| used("mem.total", "mem.avail", i)),
        "disk": line(&|i| mounts.iter().filter_map(|m| used(&format!("fs.{m}.total"), &format!("fs.{m}.avail"), i)).reduce(f64::max)),
        "write": line(&|i| sum("disk.", i)),
        "net": line(&|i| sum("net.", i)),
        "changes": changes,
    })
}

fn around(d: &Data, t: i64) -> Value { rows(d, t - 60_000, t + 30_000, 300) }

fn rows(d: &Data, a: i64, b: i64, max: usize) -> Value {
    let w = World::build(d);
    let v: Vec<Value> = d.events.iter().filter(|e| e.t >= a && e.t <= b && !matches!(e.k, Kind::Snapshot { .. } | Kind::Users { .. }) && !crate::cli::boring(e, &w))
        .map(|e| json!({"t": e.t, "k": serde_json::to_value(&e.k).ok().and_then(|v| v["k"].as_str().map(String::from)), "text": clip(&crate::cli::describe(e, &w), 300)})).collect();
    let skip = v.len().saturating_sub(max);
    Value::Array(v.into_iter().skip(skip).collect())
}

/// Un solo HTML con el periodo dentro, para adjuntarlo a un post-mortem.
pub fn report(dir: &Path, out: &Path, a: i64, b: i64) -> Result<(), String> {
    let mut i = info(dir)?;
    let (a, b) = (a.max(i["t0"].as_i64().unwrap_or(a)), b.min(i["t1"].as_i64().unwrap_or(b)));
    if a >= b {
        return Err(tr!("no hay grabación en ese periodo", "nothing recorded in that period"));
    }
    (i["t0"], i["t1"]) = (a.into(), b.into());
    let d = store::load(dir, a - 86_400_000, b, &|_| true).map_err(|e| e.to_string())?;
    let (inc, units) = Ctx::new(&d).saved(a, b);
    // Fotos repartidas por el periodo, más las de cada avería.
    let mut ts: Vec<i64> = (0..=120).map(|k| a + (b - a) * k / 120).collect();
    ts.extend(inc.iter().chain(&units).filter_map(|r| r.report.symptom.as_ref()).flat_map(|s| [s.t - 2000, s.t]));
    ts.retain(|t| (a..=b).contains(t));
    ts.sort_unstable();
    ts.dedup();
    let data = json!({
        "info": i, "overview": overview(&d, a, b, 600), "incidents": inc, "units": units,
        "at": ts.iter().map(|t| crate::cli::state_at(&d, *t, 15)).collect::<Vec<_>>(),
        "events": rows(&d, a, b, 20_000),
    });
    // `<` escapado: el contenido grabado no puede cerrar la etiqueta script.
    let html = HTML.replace(" nonce=\"__NONCE__\"", "").replace("/*__DATA__*/null", &data.to_string().replace('<', "\\u003c"));
    write_private(out, html.as_bytes()).map_err(|e| format!("{}: {e}", out.display()))
}

/// Solo legible por su dueño, como la grabación. Se escribe aparte y se renombra:
/// así no se sigue un enlace que otro haya dejado en /tmp ni se heredan permisos.
/// Un dispositivo (/dev/stdout, una tubería propia) no se puede sustituir: se escribe en él.
fn write_private(out: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let dir = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")).canonicalize()?;
    let device = (dir.starts_with("/dev") && !dir.starts_with("/dev/shm")) || dir.starts_with("/proc")
        || std::fs::symlink_metadata(out).is_ok_and(|m| !m.is_file() && !m.is_symlink() && !m.is_dir() && m.uid() == unsafe { libc::geteuid() });
    if device {
        return std::fs::OpenOptions::new().write(true).truncate(true).open(out)?.write_all(data);
    }
    let mut name = std::ffi::OsString::from(".");
    name.push(out.file_name().ok_or(std::io::ErrorKind::InvalidInput)?);
    name.push(format!(".{}", random_hex(6).map_err(std::io::Error::other)?));
    let tmp = out.with_file_name(name);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(data).and_then(|_| f.sync_all()).and_then(|_| std::fs::rename(&tmp, out)).inspect_err(|_| { let _ = std::fs::remove_file(&tmp); })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn piezas() {
        assert_eq!(unescape("a%20b+c%zz%"), "a b c%zz%");
        assert!(same("ab", "ab") && !same("ab", "ac") && !same("ab", "abc") && !same("", ""));
        assert!(HTML.contains("/*__DATA__*/null") && HTML.contains("nonce=\"__NONCE__\""));
    }
    #[test]
    fn informe_privado() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let d = std::env::temp_dir().join(format!("bbx-informe-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("ajeno"), "intacto").unwrap();
        symlink(d.join("ajeno"), d.join("i.html")).unwrap();
        write_private(&d.join("i.html"), b"x").unwrap();
        write_private(&d.join("i.html"), b"y").unwrap();
        let m = std::fs::symlink_metadata(d.join("i.html")).unwrap();
        assert!(m.is_file() && m.permissions().mode() & 0o777 == 0o600);
        assert_eq!(std::fs::read_to_string(d.join("ajeno")).unwrap(), "intacto");
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 2);
        std::fs::remove_dir_all(d).unwrap();
        use std::os::unix::fs::FileTypeExt;
        write_private(Path::new("/dev/null"), b"x").unwrap();
        assert!(std::fs::metadata("/dev/null").unwrap().file_type().is_char_device(), "sigue siendo el dispositivo");
    }
    #[test]
    fn resumen_conserva_picos_y_huecos() {
        let mut d = Data::default();
        d.series.insert("tick".into(), (0..100).map(|i| (i * 1000, 1)).collect());
        d.series.insert("cpu.sys".into(), vec![(0, 0)]);
        d.series.insert("cpu.user".into(), vec![(0, 100), (50_000, 9000), (51_000, 100)]);
        let v = overview(&d, 0, 1_000_000, 10);
        assert_eq!(v["cpu"][0], json!(90.0));
        assert_eq!(v["cpu"][9], Value::Null, "sin grabación no hay línea");
    }
}
