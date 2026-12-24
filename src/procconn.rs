//! Respaldo sin eBPF: el «proc connector» del kernel avisa por netlink de cada
//! exec y cada muerte, con su código. No dice quién mandó una señal ni qué error
//! dio una llamada, pero sí si algo murió bien o mal.
use crate::ebpf::{Raw, EXEC, EXIT};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const EV_EXEC: u32 = 2;
const EV_EXIT: u32 = 0x8000_0000;

pub struct ProcConn { fd: OwnedFd }

impl ProcConn {
    pub fn open() -> Result<ProcConn, String> {
        let err = |w: &str| format!("proc connector: {w}: {}", std::io::Error::last_os_error());
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, libc::NETLINK_CONNECTOR) };
        if fd < 0 {
            return Err(err("socket"));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let size: libc::c_int = 4 << 20;
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        sa.nl_groups = 1; // CN_IDX_PROC
        // nlmsghdr(16) + cn_msg(20) + op(4)
        let mut m = [0u8; 40];
        m[..4].copy_from_slice(&40u32.to_ne_bytes());
        m[4..6].copy_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
        m[16..20].copy_from_slice(&1u32.to_ne_bytes()); // idx
        m[20..24].copy_from_slice(&1u32.to_ne_bytes()); // val
        m[32..34].copy_from_slice(&4u16.to_ne_bytes()); // len
        m[36..40].copy_from_slice(&1u32.to_ne_bytes()); // PROC_CN_MCAST_LISTEN
        unsafe {
            libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, (&raw const size).cast(), 4);
            if libc::bind(fd.as_raw_fd(), (&raw const sa).cast(), std::mem::size_of_val(&sa) as u32) != 0 {
                return Err(err("bind"));
            }
            if libc::send(fd.as_raw_fd(), m.as_ptr().cast(), m.len(), 0) != 40 {
                return Err(err("send"));
            }
        }
        Ok(ProcConn { fd })
    }

    /// Espera a que haya avisos, como mucho `ms`. Un proceso corto solo se puede
    /// describir si se llega a tiempo de leer su /proc.
    pub fn wait(&self, ms: i32) {
        let mut p = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        unsafe { libc::poll(&mut p, 1, ms) };
    }

    pub fn drain(&self, mut f: impl FnMut(Raw)) {
        let mut b = [0u8; 8192];
        loop {
            let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of_val(&from) as libc::socklen_t;
            let n = unsafe { libc::recvfrom(self.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len(), 0, (&raw mut from).cast(), &mut len) };
            if n <= 0 {
                if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOBUFS) {
                    continue; // se perdió algo; el recorrido de /proc lo recupera
                }
                return;
            }
            // Solo el kernel (pid 0) es de fiar.
            if from.nl_pid == 0 {
                if let Some(r) = parse(&b[..n as usize]) {
                    f(r);
                }
            }
        }
    }
}

/// proc_event: what u32, cpu u32, timestamp_ns u64, datos.
fn parse(b: &[u8]) -> Option<Raw> {
    let e = b.get(36..)?;
    let u = |i: usize| e.get(i..i + 4).map(|x| u32::from_ne_bytes(x.try_into().unwrap()));
    let (pid, tgid) = (u(16)?, u(20)?);
    if pid != tgid {
        return None; // un hilo, no el proceso
    }
    let mut r: Raw = unsafe { std::mem::zeroed() };
    r.ts = u64::from_ne_bytes(e.get(8..16)?.try_into().ok()?);
    r.pid = tgid;
    r.loginuid = u32::MAX;
    match u(0)? {
        EV_EXEC => r.kind = EXEC,
        EV_EXIT => {
            r.kind = EXIT;
            r.a = u(24)? as i32;
        }
        _ => return None,
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ve_morir_a_un_hijo() {
        let Ok(c) = ProcConn::open() else { return eprintln!("sin permisos") };
        let mut p = std::process::Command::new("sh").args(["-c", "exit 7"]).spawn().unwrap();
        p.wait().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut seen = vec![];
        c.drain(|r| if r.pid == p.id() { seen.push((r.kind, r.a >> 8)) });
        assert_eq!(seen, [(EXEC, 0), (EXIT, 7)]);
    }
}
