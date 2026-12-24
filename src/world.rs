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
    kids: HashMap<u32, Vec<usize>>,
    units: HashMap<String, Vec<usize>>,
    /// Mismo programa en la misma unidad: sus ejecuciones anteriores y posteriores.
    kin: HashMap<(String, String), Vec<usize>>,
    listened: HashMap<u32, Vec<i64>>,
}

impl World {
    pub fn build(d: &Data) -> World {
        let mut w = World::default();
        for e in &d.events {
            match &e.k {
                Kind::Snapshot { procs, listeners, .. } => {
                    let set: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
                    for l in listeners {
                        w.listened.entry(l.pid).or_default().push(e.t);
                    }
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
                Kind::Listen { .. } => w.listened.entry(e.pid).or_default().push(e.t),
                _ => {}
            }
        }
        for (i, l) in w.lives.iter().enumerate() {
            w.kids.entry(l.p.ppid).or_default().push(i);
            if l.p.unit.ends_with(".service") {
                w.units.entry(l.p.unit.clone()).or_default().push(i);
            }
            w.kin.entry((crate::analyze::program(&l.p), l.p.unit.clone())).or_default().push(i);
        }
        w
    }

    fn pick<'a>(&'a self, v: Option<&'a Vec<usize>>) -> impl Iterator<Item = &'a Life> {
        v.into_iter().flatten().map(|i| &self.lives[*i])
    }
    pub fn children(&self, pid: u32) -> impl Iterator<Item = &Life> { self.pick(self.kids.get(&pid)) }
    pub fn in_unit(&self, unit: &str) -> impl Iterator<Item = &Life> { self.pick(self.units.get(unit)) }
    pub fn same_program(&self, l: &Life) -> impl Iterator<Item = &Life> {
        self.pick(self.kin.get(&(crate::analyze::program(&l.p), l.p.unit.clone())))
    }
    pub fn listened(&self, l: &Life) -> bool {
        self.listened.get(&l.p.pid).is_some_and(|v| v.iter().any(|t| *t >= l.p.start && l.end.is_none_or(|x| *t <= x + 1000)))
    }

    fn start(&mut self, p: Proc, t: i64) {
        if let Some(l) = self.by_pid.get(&p.pid).and_then(|v| v.last()).map(|i| &mut self.lives[*i]) {
            if l.end.is_none() {
                if l.p.cmd == p.cmd && (l.p.start - p.start).abs() < 3000 {
                    if l.p.unit.is_empty() {
                        l.p.unit = p.unit; // ahora sí consta su unidad
                    }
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

/// Apunta que se abre o se cierra una escucha. Puede haber varias iguales: con
/// SO_REUSEPORT cada proceso, o cada socket de uno mismo, tiene la suya.
pub fn apply_listen(v: &mut Vec<Listener>, l: Listener, open: bool) -> Option<Listener> {
    if open {
        v.push(l);
        return None;
    }
    let same = |x: &Listener| x.port == l.port && x.addr == l.addr && same_net(x.ns, l.ns);
    let i = v.iter().position(|x| same(x) && x.pid == l.pid).or_else(|| v.iter().position(same))?;
    Some(v.swap_remove(i))
}

/// Puertos en escucha en el instante `t`.
pub fn listeners_at(d: &Data, t: i64) -> Vec<Listener> {
    let mut v = sockets_at(d, t);
    v.dedup_by(|a, b| a.same_socket(b));
    v
}

/// Igual, pero con cada socket: un proceso puede tener varios en el mismo puerto.
pub fn sockets_at(d: &Data, t: i64) -> Vec<Listener> {
    let mut v: Vec<Listener> = vec![];
    let mut names: HashMap<u32, String> = HashMap::new();
    for e in d.events.iter().take_while(|e| e.t <= t) {
        match &e.k {
            Kind::Snapshot { procs, listeners, .. } => {
                v.clone_from(listeners);
                names.extend(procs.iter().map(|p| (p.pid, p.comm.clone())));
            }
            Kind::Exec { p } => { names.insert(e.pid, p.comm.clone()); }
            Kind::Listen { port, addr, open, ns } => {
                let comm = names.get(&e.pid).cloned().unwrap_or_default();
                apply_listen(&mut v, Listener { port: *port, addr: addr.clone(), pid: e.pid, comm, ns: *ns }, *open);
            }
            _ => {}
        }
    }
    v.sort_by(|a, b| (a.port, &a.addr, a.ns, a.pid).cmp(&(b.port, &b.addr, b.ns, b.pid)));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn el_nombre_del_hilo_no_cuenta() {
        let l = |comm: &str, pid| Listener { port: 80, addr: "::".into(), pid, comm: comm.into(), ns: 1 };
        assert!(l("java", 5).same_socket(&l("http-nio-80", 5)) && !l("java", 5).same_socket(&l("java", 6)));
    }
    #[test]
    fn puertos_por_espacio_de_red() {
        let l = |t, pid, open, ns| Event { t, pid, k: Kind::Listen { port: 80, addr: "0.0.0.0".into(), open, ns } };
        let d = Data { events: vec![l(1, 10, true, 1), l(2, 20, true, 2), l(3, 20, false, 2), l(4, 11, true, 1), l(5, 11, true, 1), l(6, 11, false, 1)], ..Default::default() };
        let at = |t| listeners_at(&d, t).iter().map(|l| l.pid).collect::<Vec<_>>();
        assert_eq!(at(2), [10, 20]);
        assert_eq!(at(3), [10], "parar el contenedor no cierra el puerto del servidor");
        assert_eq!(at(6), [10, 11], "SO_REUSEPORT: queda otra escucha abierta");
    }
}
