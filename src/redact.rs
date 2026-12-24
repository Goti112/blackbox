//! Tapa secretos antes de grabarlos: lo que no se guarda no se puede filtrar.
//! Es una red de seguridad por nombres conocidos, no una garantía.

const WORDS: [&str; 19] = ["requirepass", "masterauth", "psk", "_pass", "_pwd", "_key", "passw", "passin", "passout", "passphrase", "secret", "token", "apikey", "api_key", "api-key", "credential", "private_key", "private-key", "authorization"];

/// `pass`, `DBPASS`, `pwd`…: solo si el nombre acaba ahí (`passenger` no lo es).
fn ends_in_pass(k: &str) -> bool {
    let k = k.trim_end_matches(['"', '\'']);
    (k.ends_with("pass") || k.ends_with("pwd")) && !k.ends_with("bypass") && !k.ends_with("compass")
}

fn sensitive(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    WORDS.iter().any(|w| l.contains(w)) || ends_in_pass(&l)
}

/// `servidor:puerto`, quizá varios separados por comas.
fn only_ports(auth: &str) -> bool {
    auth.starts_with('[') || auth.split(',').all(|p| p.split_once(':').is_none_or(|(_, n)| n.bytes().all(|b| b.is_ascii_digit())))
}

/// Usuario que en realidad es una credencial: `https://TOKEN@servidor`.
fn token_user(scheme: &str, user: &str) -> bool {
    scheme.ends_with("http") || scheme.ends_with("https") || user.len() >= 20 || ["ghp_", "gho_", "ghs_", "github_pat_", "glpat-"].iter().any(|p| user.starts_with(p))
}

/// `esquema://usuario:clave@` → `esquema://usuario:***@`. Con `cut`, el texto llegó
/// cortado y a la última dirección puede faltarle la `@` que delata la clave.
fn url_creds(s: &str, cut: bool) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out += head;
        let scheme = head[..i].to_ascii_lowercase();
        let word = &tail[..tail.find(|c: char| c.is_whitespace() || c == '"' || c == '\'').unwrap_or(tail.len())];
        let end = word.find(['/', '?', '#']).unwrap_or(word.len());
        let auth = &word[..end];
        let web = scheme.ends_with("http") || scheme.ends_with("https");
        let whole = cut && word.len() == tail.len(); // el corte cae en esta dirección
        // `u:12/x@h`: lo que parece un puerto es el principio de una clave. En la web
        // hay `@` corrientes, en la consulta o en `/@autor/paquete`.
        let path = if web { word[end..].split(['?', '#']).next().unwrap_or("") } else { &word[end..] };
        let late = !auth.starts_with('[') && !path.starts_with("/@") && (path.contains('@') || (whole && !web && !path.is_empty()));
        let mut next = end;
        if let Some(at) = auth.rfind('@') {
            let user = &auth[..at];
            match user.find(':') {
                Some(c) => { out += &user[..c]; out += ":***"; }
                None if token_user(&scheme, user) => out += "***",
                None => out += user,
            }
            out += &auth[at..];
        } else if let Some(c) = auth.find(':').filter(|_| !only_ports(auth) || late || (whole && end == word.len())) {
            // Clave con una barra sin codificar, o dirección cortada antes de la `@`.
            out += &auth[..c];
            out += ":***";
            next = word.rfind('@').unwrap_or(if whole { word.len() } else { end });
        } else if cut && end == tail.len() && token_user(&scheme, auth) {
            out += "***";
        } else {
            out += auth;
        }
        rest = &tail[next..];
    }
    out + rest
}

pub fn args(a: &[String]) -> String { args_of(a, false) }

/// Igual, para una línea de órdenes que el kernel entregó cortada.
pub fn args_cut(a: &[String]) -> String { args_of(a, true) }

fn args_of(a: &[String], cut: bool) -> String {
    let mut out: Vec<String> = Vec::with_capacity(a.len());
    let mut hide = false;
    for (i, x) in a.iter().enumerate() {
        let cut = cut && i + 1 == a.len();
        if hide {
            out.push("***".into());
            hide = false;
        } else if let Some((k, _)) = x.split_once('=').filter(|(k, _)| i > 0 && !k.contains(char::is_whitespace) && sensitive(k)) {
            out.push(format!("{k}=***"));
        } else if x.contains(char::is_whitespace) {
            out.push(line_of(x, cut)); // sh -c "…"
        } else if x.starts_with("pass:") {
            out.push("pass:***".into()); // openssl
        } else {
            // `{"password":"x"}`, `X-Api-Key:x`, `https://h/?a=1&token=x`
            let r = if i > 0 { line_of(x, cut) } else { url_creds(x, cut) };
            // `--password x`: si la clave no iba pegada, es el argumento siguiente.
            hide = i > 0 && x.starts_with('-') && sensitive(x) && r == *x;
            out.push(r);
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
pub fn line(s: &str) -> String { line_of(s, false) }

fn line_of(s: &str, cut_short: bool) -> String {
    let mut words: Vec<String> = s.split(' ').map(String::from).collect();
    short_flags(&mut words);
    let s = url_creds(&words.join(" "), cut_short);
    let l = s.to_ascii_lowercase();
    let mut cut: Option<usize> = None;
    for w in WORDS.into_iter().chain(["pass", "pwd"]) {
        for (i, _) in l.match_indices(w) {
            // Tras la palabra (y lo que quede del nombre) debe venir un separador.
            let after = i + l[i..].find(|c: char| !(c.is_alphanumeric() || "_-.\"'".contains(c))).unwrap_or(l.len() - i);
            if matches!(w, "pass" | "pwd") && !ends_in_pass(&l[..after]) {
                continue;
            }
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
        for x in ["error pass=x1", "error DBPASS=x1", "SMTPPASS: x1", "pwd = x1", "\"pass\": \"x1\"", "app --pass x1", "git clone https://x1@github.com/o/r", "postgres://u:x1/x1@h/db"] {
            assert!(!line(x).contains("x1"), "{x} → {}", line(x));
        }
        for x in ["bypass=on", "passenger: 3", "http://h:80/a", "mongodb://a:1,b:2/db", "ssh://git@h/r", "http://[::1]:80/", "first pass ok"] {
            assert_eq!(line(x), x);
        }
        for x in ["{\"password\":\"x1\"}", "X-Api-Key:x1", "-HX-Api-Key:x1", "https://h/?user=1&token=x1", "--data={\"secret\":\"x1\"}", "postgres://u:12/x1@h/db", "https://u:12/x1@h/db", "amqp://u:x1?x1@h"] {
            let r = a(&format!("app|{x}|fin"));
            assert!(!r.contains("x1") && r.ends_with(" fin"), "{x} → {r}");
        }
        for x in ["http://h:80/login?mail=a@b.es", "http://h:80/@autor/paquete", "postgres://h:5432/db", "--port=80", "-v|/a:/b", "k=v", "https://h/a?b=1"] {
            assert_eq!(a(&format!("app|{x}")), format!("app {}", x.replace('|', " ")));
        }
        // Cortadas a 255 bytes: ya no se ve la `@`.
        let c = |s: &str| args_cut(&s.split('|').map(String::from).collect::<Vec<_>>());
        assert_eq!(c("app|--db|postgres://u:x1"), "app --db postgres://u:***");
        assert_eq!(c("app|postgres://u:ab/x1"), "app postgres://u:***");
        assert_eq!(c("app|postgres://u:12/x1"), "app postgres://u:***");
        assert_eq!(c("app|http://h:80/una/ruta"), "app http://h:80/una/ruta");
        assert_eq!(c("app|postgres://u:12"), "app postgres://u:***");
        assert_eq!(c("git|clone|https://x1"), "git clone https://***");
        assert_eq!(c("sh|-c|app postgres://u:x1"), "sh -c app postgres://u:***");
        assert_eq!(a("openssl|rsa|-passin|pass:x1"), "openssl rsa -passin ***");
        let f = |n: &str| private_file(std::path::Path::new(n));
        assert!(f("/srv/.env") && f("/etc/ssl/a.key") && f("/etc/shadow-") && !f("/etc/passwd") && !f("/etc/nginx/nginx.conf"));
    }
}
