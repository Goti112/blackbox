//! Tapa secretos antes de grabarlos: lo que no se guarda no se puede filtrar.
//! Es una red de seguridad por nombres conocidos, no una garantía.

const WORDS: [&str; 17] = ["requirepass", "masterauth", "psk", "_pass", "_pwd", "_key", "passw", "passphrase", "secret", "token", "apikey", "api_key", "api-key", "credential", "private_key", "private-key", "authorization"];

fn sensitive(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    WORDS.iter().any(|w| l.contains(w)) || matches!(l.trim_start_matches('-'), "pwd" | "pass")
}

/// `esquema://usuario:clave@` → `esquema://usuario:***@`
fn url_creds(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out += head;
        let end = tail.find(|c: char| c == '/' || c.is_whitespace() || c == '"' || c == '\'').unwrap_or(tail.len());
        let auth = &tail[..end];
        match auth.rfind('@').and_then(|at| Some((auth[..at].find(':')?, at))) {
            Some((colon, at)) => {
                out += &auth[..colon];
                out += ":***";
                out += &auth[at..];
            }
            None => out += auth,
        }
        rest = &tail[end..];
    }
    out + rest
}

pub fn args(a: &[String]) -> String {
    let mut out: Vec<String> = Vec::with_capacity(a.len());
    let mut hide = false;
    for (i, x) in a.iter().enumerate() {
        if hide {
            out.push("***".into());
            hide = false;
        } else if let Some((k, _)) = x.split_once('=').filter(|(k, _)| i > 0 && !k.contains(char::is_whitespace) && sensitive(k)) {
            out.push(format!("{k}=***"));
        } else if x.contains(char::is_whitespace) {
            out.push(line(x)); // sh -c "…"
        } else {
            hide = i > 0 && x.starts_with('-') && sensitive(x);
            out.push(url_creds(x));
        }
    }
    short_flags(&mut out);
    crate::util::clean(&out.join(" "))
}

/// Claves que ciertos programas aceptan en opciones cortas: `mysql -pX`,
/// `redis-cli -a X`, `curl -u usuario:X`.
fn short_flags(words: &mut [String]) {
    let (mut prog, mut prev) = (String::new(), String::new());
    for w in words {
        let b = w.rsplit('/').next().unwrap_or("").trim_start_matches(['"', '\'', '(']).to_string();
        let cur = w.clone();
        let mysql = prog.starts_with("mysql") || prog.starts_with("mariadb");
        if (mysql || prog == "sshpass") && w.starts_with("-p") && !w.starts_with("--") && w.len() > 2 {
            *w = "-p***".into();
        } else if (prog == "sshpass" && prev == "-p") || (prog == "redis-cli" && prev == "-a") {
            *w = "***".into();
        } else if matches!(prog.as_str(), "curl" | "wget") {
            let glued = w.starts_with("-u") && w.len() > 2;
            if matches!(prev.as_str(), "-u" | "--user" | "-U" | "--proxy-user") || glued || w.starts_with("--user=") {
                if let Some(i) = w.find(':') {
                    *w = format!("{}:***", &w[..i]);
                }
            }
        }
        if ["mysql", "mariadb"].iter().any(|x| b.starts_with(x)) || matches!(b.as_str(), "sshpass" | "redis-cli" | "curl" | "wget") {
            prog = b;
        }
        prev = cur;
    }
}

/// ¿Archivo hecho para guardar secretos? De esos nunca se graba el contenido.
pub fn private_file(p: &std::path::Path) -> bool {
    let n = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    n.starts_with(".env") || n.starts_with("id_") || n.contains("shadow") || n.contains("htpasswd") || n.contains("secret") || n.contains("credential") || n.contains("passw") && n != "passwd"
        || [".env", ".key", ".pem", ".p12", ".pfx", ".jks", ".kdbx", ".keytab", ".ovpn", ".nmconnection"].iter().any(|e| n.ends_with(e))
        || matches!(n.as_str(), ".pgpass" | ".netrc" | ".my.cnf" | "debian.cnf" | "opasswd" | "chap-secrets" | "krb5.keytab")
}

/// Un archivo de configuración entero, línea a línea: hay secretos que ocupan
/// varias líneas o van separados solo por un espacio.
pub fn text(s: &str) -> Vec<String> {
    let mut key = false;
    let mut under: Option<usize> = None; // sangría de una clave YAML sin valor
    s.lines().map(|l| {
        let indent = l.len() - l.trim_start().len();
        if l.contains("-----BEGIN") && l.contains("PRIVATE KEY") {
            key = !l.contains("-----END");
            return "***".to_string();
        }
        if key {
            key = !l.contains("-----END");
            return "***".to_string();
        }
        if let Some(n) = under {
            if l.trim().is_empty() || indent > n || (indent == n && l.trim_start().starts_with("- ")) {
                return format!("{}***", &l[..indent]);
            }
            under = None;
        }
        let r = line(l);
        let t = l.trim();
        if let Some(k) = t.strip_suffix(':').or_else(|| t.strip_suffix(['|', '>']).and_then(|x| x.trim_end().strip_suffix(':'))) {
            if sensitive(k) {
                under = Some(indent);
            }
        }
        let mut w = t.split_whitespace();
        match (w.next(), w.next(), w.next()) {
            (Some(k), Some(_), None) if r == l && sensitive(k) && !k.starts_with(['#', '<', '/']) => format!("{}{k} ***", &l[..indent]),
            _ => r,
        }
    }).collect()
}

/// Una línea de log, de configuración o de shell.
pub fn line(s: &str) -> String {
    let mut words: Vec<String> = s.split(' ').map(String::from).collect();
    short_flags(&mut words);
    let s = url_creds(&words.join(" "));
    let l = s.to_ascii_lowercase();
    if l.len() != s.len() {
        return s;
    }
    let mut cut: Option<usize> = None;
    for w in WORDS {
        for (i, _) in l.match_indices(w) {
            // Tras la palabra (y lo que quede del nombre) debe venir un separador.
            let after = i + l[i..].find(|c: char| !(c.is_alphanumeric() || "_-.\"'".contains(c))).unwrap_or(l.len() - i);
            let rest = l[after..].trim_start();
            let flag = l[..i].rfind(char::is_whitespace).map_or(l.as_str(), |p| &l[p + 1..]).starts_with('-');
            if rest.starts_with('=') || rest.starts_with(':') || (flag && !rest.is_empty()) {
                let sep = usize::from(rest.starts_with(['=', ':']));
                let pos = l.len() - rest.len() + sep;
                cut = Some(cut.map_or(pos, |c| c.min(pos)));
            }
        }
    }
    match cut {
        Some(c) if !s[c..].trim().is_empty() => format!("{} ***", s[..c].trim_end()),
        _ => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tapa() {
        let a = |s: &str| args(&s.split('|').map(String::from).collect::<Vec<_>>());
        assert_eq!(a("app|--password|x1|run"), "app --password *** run");
        assert_eq!(a("app|--db-password=x1|run"), "app --db-password=*** run");
        assert_eq!(a("psql|postgres://u:x1@h/db"), "psql postgres://u:***@h/db");
        assert_eq!(a("sh|-c|TOKEN=x1 app"), "sh -c TOKEN=***");
        assert_eq!(a("cat|/etc/passwd"), "cat /etc/passwd");
        assert_eq!(line("DB_PASSWORD=x1"), "DB_PASSWORD= ***");
        assert_eq!(line("\"apiKey\": \"x1\","), "\"apiKey\": ***");
        assert_eq!(line("curl http://a:x1@b y http://c/d"), "curl http://a:***@b y http://c/d");
        assert_eq!(line("Failed password for root"), "Failed password for root");
        assert_eq!(line("listen 80;"), "listen 80;");
        assert_eq!(a("mysql|-uroot|-px1|db"), "mysql -uroot -p*** db");
        assert_eq!(a("/usr/bin/curl|-u|root:x1|http://h"), "/usr/bin/curl -u root:*** http://h");
        assert_eq!(a("redis-cli|-a|x1|ping"), "redis-cli -a *** ping");
        assert_eq!(a("sh|-c|mysqldump -px1 db > /d"), "sh -c mysqldump -p*** db > /d");
        assert_eq!(a("ps|-p|12"), "ps -p 12");
        assert_eq!(a("mkdir|-p|/a"), "mkdir -p /a");
        assert_eq!(line("STRIPE_KEY=x1"), "STRIPE_KEY= ***");
        assert_eq!(text("a: 1\npassword:\n  x1\nb: 2"), ["a: 1", "password:", "  ***", "b: 2"]);
        assert_eq!(text("requirepass x1\nport 6379"), ["requirepass ***", "port 6379"]);
        assert_eq!(text("k\n-----BEGIN RSA PRIVATE KEY-----\nx1\n-----END RSA PRIVATE KEY-----\nz"), ["k", "***", "***", "***", "z"]);
        let f = |n: &str| private_file(std::path::Path::new(n));
        assert!(f("/srv/.env") && f("/etc/ssl/a.key") && f("/etc/shadow-") && !f("/etc/passwd") && !f("/etc/nginx/nginx.conf"));
    }
}
