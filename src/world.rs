//! Reconstruye el estado de la máquina a partir de lo grabado.
use crate::model::*;
use crate::store::Data;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug)]
pub struct Life {
    pub p: Proc,
    /// `None`: seguía vivo al final de lo grabado.
    pub end: Option<i64>,
    pub code: i32,
    pub sig: i32,
    pub known: bool,
    pub last_open: Option<(String, i32)>,
    /// Nombre al morir: el del hilo principal, que un programa puede cambiar.
    pub t_seen: i64,
    /// Siguió como otro programa (exec): no es una muerte.
    pub replaced: bool,
}

impl Life {
    pub fn alive(&self, t: i64) -> bool { self.p.start <= t && self.end.is_none_or(|e| e > t) }
    pub fn failed(&self) -> bool { self.known && !self.replaced && self.end.is_some() && (self.code != 0 || self.sig != 0) }
}

#[derive(Default)]
pub struct World {
    pub lives: Vec<Life>,
    by_pid: HashMap<u32, Vec<usize>>,
}

impl World {
    pub fn build(d: &Data) -> World {
        let mut w = World::default();
        for e in &d.events {
            match &e.k {
                Kind::Snapshot { procs, .. } => {
                    let set: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
                    for p in procs {
                        w.start(p.clone(), e.t);
                    }
                    // Lo que ya no está en la foto murió sin que nadie lo viera.
                    for l in w.lives.iter_mut().filter(|l| l.end.is_none() && !set.contains(&l.p.pid)) {
                        l.end = Some(e.t);
                        l.known = false;
                    }
                }
                Kind::Exec { p } => w.start(p.proc(e.pid), e.t),
                Kind::Exit { code, sig, last_open, known, .. } => {
                    if let Some(i) = w.by_pid.get(&e.pid).and_then(|v| v.last()) {
                        let l = &mut w.lives[*i];
                        if l.end.is_none() {
                            l.end = Some(e.t);
                            (l.code, l.sig, l.known, l.last_open) = (*code, *sig, *known, last_open.clone());
                        }
                    }
                }
                _ => {}
            }
        }
        w
    }

    fn start(&mut self, p: Proc, t: i64) {
        if let Some(l) = self.by_pid.get(&p.pid).and_then(|v| v.last()).map(|i| &mut self.lives[*i]) {
            if l.end.is_none() {
                if l.p.cmd == p.cmd && (l.p.start - p.start).abs() < 3000 {
                    return; // el mismo, visto otra vez
                }
                l.end = Some(t.min(p.start.max(l.p.start)));
                l.replaced = true;
            }
        }
        self.by_pid.entry(p.pid).or_default().push(self.lives.len());
        self.lives.push(Life { t_seen: t, p, end: None, code: 0, sig: 0, known: false, last_open: None, replaced: false });
    }

    /// El proceso que tenía ese PID en `t` (o el último que lo tuvo antes).
    pub fn get(&self, pid: u32, t: i64) -> Option<&Life> {
        let v = self.by_pid.get(&pid)?;
        let seen = |slack| v.iter().rev().map(|i| &self.lives[*i]).find(|l| l.p.start.min(l.t_seen) <= t + slack);
        seen(0).or_else(|| seen(50))
    }

    /// Como `get`, pero si el proceso hizo exec en ese mismo instante elige el
    /// programa que coincide con el nombre visto por el kernel.
    pub fn get_as(&self, pid: u32, t: i64, comm: &str) -> Option<&Life> {
        self.by_pid.get(&pid)?.iter().rev().map(|i| &self.lives[*i])
            .find(|l| l.p.comm == comm && (l.p.start - 50..=l.end.unwrap_or(i64::MAX).saturating_add(50)).contains(&t))
            .or_else(|| self.get(pid, t))
    }

    pub fn ancestors(&self, pid: u32, t: i64) -> Vec<&Life> {
        let mut out = vec![];
        let mut cur = pid;
        while let Some(l) = self.get(cur, t).filter(|_| cur > 1 && out.len() < 16) {
            out.push(l);
            cur = l.p.ppid;
        }
        out
    }

    pub fn alive(&self, t: i64) -> impl Iterator<Item = &Life> {
        self.lives.iter().filter(move |l| l.alive(t))
    }
}

/// Puertos en escucha en el instante `t`.
pub fn listeners_at(d: &Data, t: i64) -> Vec<Listener> {
    let mut m: HashMap<(u16, String), Listener> = HashMap::new();
    let mut names: HashMap<u32, String> = HashMap::new();
    for e in d.events.iter().take_while(|e| e.t <= t) {
        match &e.k {
            Kind::Snapshot { procs, listeners } => {
                m = listeners.iter().map(|l| ((l.port, l.addr.clone()), l.clone())).collect();
                names.extend(procs.iter().map(|p| (p.pid, p.comm.clone())));
            }
            Kind::Exec { p } => { names.insert(e.pid, p.comm.clone()); }
            Kind::Listen { port, addr, open: true } => {
                let comm = names.get(&e.pid).cloned().unwrap_or_default();
                m.insert((*port, addr.clone()), Listener { port: *port, addr: addr.clone(), pid: e.pid, comm });
            }
            Kind::Listen { port, addr, open: false } => { m.remove(&(*port, addr.clone())); }
            _ => {}
        }
    }
    let mut v: Vec<_> = m.into_values().collect();
    v.sort_by_key(|l| (l.port, l.addr.clone()));
    v
}
