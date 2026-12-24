//! Instalación como servicio de systemd.
use crate::tr;
use std::path::Path;
use std::process::Command;

const BIN: &str = "/usr/local/bin/blackbox";
const UNIT: &str = "/etc/systemd/system/blackbox.service";

// Sin ProtectSystem ni nada que cree un espacio de montajes propio: el grabador
// tiene que ver los discos tal como los ve la máquina.
const SERVICE: &str = "[Unit]
Description=Caja negra del servidor (blackbox)
Documentation=https://github.com/Goti112/blackbox
DefaultDependencies=no
After=local-fs.target systemd-journald.service
Before=shutdown.target
Conflicts=shutdown.target

[Service]
ExecStart=/usr/local/bin/blackbox record --quiet
Restart=always
RestartSec=5
StateDirectory=blackbox
StateDirectoryMode=0700
UMask=0077
Nice=-5
OOMScoreAdjust=-900
MemoryMax=256M
CPUQuota=50%
LimitMEMLOCK=infinity
NoNewPrivileges=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
IPAddressDeny=any
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_SYSLOG CAP_SYS_RESOURCE CAP_SYS_NICE CAP_NET_ADMIN CAP_KILL

[Install]
WantedBy=sysinit.target
";

fn systemctl(args: &[&str]) -> Result<(), String> {
    let s = Command::new("systemctl").args(args).status().map_err(|e| format!("systemctl: {e}"))?;
    if s.success() { Ok(()) } else { Err(format!("systemctl {} falló ({s})", args.join(" "))) }
}

fn check() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(tr!("hace falta root: usa sudo", "root required: use sudo"));
    }
    if !Path::new("/run/systemd/system").exists() {
        return Err(tr!("esta máquina no usa systemd. Lanza «blackbox record» con tu gestor de servicios", "this machine does not run systemd. Run “blackbox record” from your service manager"));
    }
    Ok(())
}

pub fn install() -> Result<(), String> {
    check()?;
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    if me != Path::new(BIN) {
        // Copiar y renombrar: no se puede escribir sobre un binario en uso.
        let tmp = format!("{BIN}.new");
        std::fs::copy(&me, &tmp).and_then(|_| std::fs::rename(&tmp, BIN)).map_err(|e| format!("{BIN}: {e}"))?;
    }
    std::fs::write(UNIT, SERVICE).map_err(|e| format!("{UNIT}: {e}"))?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "--quiet", "blackbox"])?;
    systemctl(&["restart", "blackbox"])?;
    println!("{}", tr!("Instalado y grabando. Prueba: sudo blackbox status · sudo blackbox incidents · sudo blackbox web", "Installed and recording. Try: sudo blackbox status · sudo blackbox incidents · sudo blackbox web"));
    Ok(())
}

pub fn uninstall(purge: bool) -> Result<(), String> {
    check()?;
    let _ = systemctl(&["disable", "--now", "blackbox"]);
    for f in [UNIT, BIN] {
        match std::fs::remove_file(f) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("{f}: {e}")),
            _ => {}
        }
    }
    systemctl(&["daemon-reload"])?;
    if purge {
        std::fs::remove_dir_all("/var/lib/blackbox").map_err(|e| format!("/var/lib/blackbox: {e}"))?;
        println!("{}", tr!("Desinstalado y grabación borrada.", "Uninstalled and recording deleted."));
    } else {
        println!("{}", tr!("Desinstalado. La grabación sigue en /var/lib/blackbox (--purge la borra).", "Uninstalled. The recording remains in /var/lib/blackbox (--purge deletes it)."));
    }
    Ok(())
}
