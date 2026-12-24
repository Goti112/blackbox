//! Qué se graba. Los eventos son hechos; las métricas, series escalonadas:
//! un punto vale hasta el siguiente y `GONE` marca que la serie desapareció.
use serde::{Deserialize, Serialize};

pub const GONE: i64 = i64::MIN;

fn is_zero(v: &u32) -> bool { *v == 0 }
fn no(v: &bool) -> bool { !*v }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Event {
    pub t: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pid: u32,
    #[serde(flatten)]
    pub k: Kind,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub cmd: String,
    pub uid: u32,
    /// Usuario que inició la sesión, aunque luego usara sudo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<u32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unit: String,
    /// Inicio en ms epoch.
    pub start: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Listener {
    pub port: u16,
    pub addr: String,
    pub pid: u32,
    pub comm: String,
    /// Espacio de red: cada contenedor tiene su propio puerto 80. 0 si no consta.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ns: u32,
}

/// Con uno sin identificar no se puede descartar que sea el mismo.
impl Listener {
    /// El nombre no cuenta: la sonda da el del hilo y /proc el del proceso.
    pub fn same_socket(&self, o: &Listener) -> bool { (self.port, &self.addr, self.ns, self.pid) == (o.port, &o.addr, o.ns, o.pid) }
}

pub fn same_net(a: u32, b: u32) -> bool { a == b || a == 0 || b == 0 }

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FileOp { Write, Create, Delete, Rename, Attr }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "k", rename_all = "snake_case")]
pub enum Kind {
    Start { version: String, host: String, kernel: String, boot: String, ebpf: bool },
    Stop,
    /// Foto completa al abrir cada segmento, para no depender de los anteriores.
    Snapshot { procs: Vec<Proc>, listeners: Vec<Listener>, #[serde(default)] host: String },
    /// Quién es cada UID en la máquina grabada: donde se analice puede ser otro.
    Users { names: Vec<(u32, String)> },
    Exec { #[serde(flatten)] p: ExecInfo },
    Exit {
        comm: String,
        #[serde(default)] code: i32,
        #[serde(default)] sig: i32,
        /// Última ruta que no pudo abrir antes de acabar mal, con su errno.
        #[serde(default, skip_serializing_if = "Option::is_none")] last_open: Option<(String, i32)>,
        /// `false` si solo se sabe que desapareció (modo sin eBPF).
        #[serde(default)] known: bool,
    },
    Signal { sig: i32, from: u32, from_comm: String, #[serde(default, skip_serializing_if = "no")] kernel: bool },
    Oom { comm: String, by: u32 },
    Listen { port: u16, addr: String, open: bool, #[serde(default, skip_serializing_if = "is_zero")] ns: u32 },
    ConnFail { port: u16, addr: String, comm: String, #[serde(default, skip_serializing_if = "is_zero")] ns: u32 },
    Err { errno: i32, call: String, comm: String, count: u32, #[serde(default, skip_serializing_if = "String::is_empty")] arg: String, #[serde(default, skip_serializing_if = "is_zero")] ns: u32 },
    Write { mount: String, bytes: u64, #[serde(default, skip_serializing_if = "is_zero")] creates: u32, comm: String, #[serde(default, skip_serializing_if = "String::is_empty")] file: String },
    File {
        path: String,
        op: FileOp,
        #[serde(default, skip_serializing_if = "String::is_empty")] by: String,
        #[serde(default, skip_serializing_if = "Option::is_none")] user: Option<u32>,
        #[serde(default, skip_serializing_if = "String::is_empty")] diff: String,
    },
    Unit { unit: String, state: String, #[serde(default, skip_serializing_if = "String::is_empty")] detail: String },
    Log { src: String, prio: u8, msg: String },
    Link { iface: String, up: bool },
    /// El reloj del sistema saltó `delta` ms.
    Clock { delta: i64 },
    Dropped { n: u64 },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ExecInfo {
    pub ppid: u32,
    pub comm: String,
    pub cmd: String,
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<u32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unit: String,
    pub start: i64,
}

impl ExecInfo {
    pub fn proc(&self, pid: u32) -> Proc {
        Proc {
            pid, ppid: self.ppid, comm: self.comm.clone(), cmd: self.cmd.clone(),
            uid: self.uid, login: self.login, unit: self.unit.clone(), start: self.start,
        }
    }
}
