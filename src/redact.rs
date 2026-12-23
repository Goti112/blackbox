//! Tapa secretos antes de grabarlos: lo que no se guarda no se puede filtrar.
//! Es una red de seguridad por nombres conocidos, no una garantía.

const WORDS: [&str; 11] = ["passw", "passphrase", "secret", "token", "apikey", "api_key", "api-key", "credential", "private_key", "private-key", "authorization"];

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
    crate::util::clean(&out.join(" "))
}

/// Una línea de log, de configuración o de shell.
pub fn line(s: &str) -> String {
    let s = url_creds(s);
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
    }
}
