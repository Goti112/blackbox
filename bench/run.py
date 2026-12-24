#!/usr/bin/env python3
"""Banco de averías: rompe cosas de verdad y comprueba si blackbox acierta.

Hay UNA grabación continua y varias averías a la vez, así que cada escenario es
ruido para los demás. Los nombres, puertos y tiempos son aleatorios y ningún
nombre delata la causa. Cada escenario declara la verdad por adelantado.

    sudo python3 bench/run.py --n 100 --seed 1            # conjunto de ajuste
    sudo python3 bench/run.py --set reserva --seed 7      # conjunto reservado
"""
import argparse, collections, concurrent.futures as cf, json, os, random, signal, subprocess, sys, textwrap, threading, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = Path("/var/tmp/bbx-bench")
PY = sys.executable
A = "orders billing search media notify ledger catalog session report geo pricing stock mail chat audit feed asset token voucher quote".split()
B = "api worker svc daemon proxy sync hub gate relay core".split()
KEPT = []
_lock = threading.Lock()
_ports = iter(range(21000, 32000))
_ids = iter(range(10**9))


class Env:
    """Lo que un escenario necesita para montar su avería."""

    def __init__(self, rng):
        self.r = rng
        self.id = next(_ids)
        self.used = set()
        self.name = self.word()
        self.dir = BASE / "apps" / self.name
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o755)
        self.log = BASE / "logs" / f"{self.name}.log"
        self.etc = Path("/etc/bbx-bench") / self.name
        self.procs = []
        self.mnt = None
        self.keep = False  # dejar vivo hasta después de preguntar

    def word(self):
        while True:
            w = f"{self.r.choice(A)}{self.r.choice(B)}{self.r.randrange(100, 999)}"
            if w not in self.used:
                self.used.add(w)
                return w

    def port(self):
        with _lock:
            return next(_ports)

    def script(self, name, body, where=None):
        p = (where or self.dir) / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(body).lstrip())
        p.chmod(0o755)
        return p

    def app(self, body, name=None):
        """Programa con registro propio; `log()` y `cfg()` como en uno normal."""
        name = name or self.name
        head = f"""#!{PY}
import os, sys, time, socket, signal, traceback
LOG = {str(BASE / 'logs' / (name + '.log'))!r}
def log(*a):
    with open(LOG, "a") as f: print(time.strftime("%F %T"), *a, file=f, flush=True)
def cfg(p): return dict(l.strip().split("=", 1) for l in open(p) if "=" in l)
"""
        p = self.dir / name
        p.write_text(head + textwrap.dedent(body))
        p.chmod(0o755)
        f = BASE / "logs" / (name + ".log")
        f.touch()
        f.chmod(0o666)
        return p

    def start(self, *cmd, via="supervisord", **kw):
        """Lanza algo como lo haría un supervisor, cron o una sesión SSH."""
        p = subprocess.Popen([str(BASE / "bin" / via), *map(str, cmd)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, **kw)
        self.procs.append(p)
        return p

    def pid_of(self, launcher):
        for _ in range(100):
            try:
                kids = Path(f"/proc/{launcher.pid}/task/{launcher.pid}/children").read_text().split()
                if kids:
                    return int(kids[0])
            except OSError:
                pass
            time.sleep(0.02)
        raise RuntimeError("sin hijo")

    def sh(self, cmd, via="sshd"):
        """Alguien teclea esto en una terminal."""
        return self.start("/bin/bash", "-c", cmd, via=via).wait(30)

    def disk(self, mb=48, inodes=None):
        img = BASE / f"img{self.id}"
        self.mnt = Path(f"/srv/bbx{self.id}")
        self.mnt.mkdir(parents=True, exist_ok=True)
        subprocess.run(["truncate", "-s", f"{mb}M", img], check=True)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-m", "0", *(["-N", str(inodes)] if inodes else []), str(img)], check=True)
        subprocess.run(["mount", "-o", "loop", img, self.mnt], check=True)
        self.mnt.chmod(0o777)
        return self.mnt

    def nap(self, a=0.3, b=1.2):
        time.sleep(self.r.uniform(a, b))

    def wait_end(self, p, timeout=40):
        p.wait(timeout)
        return time.time()

    def close(self, force=False):
        if self.keep and not force:
            KEPT.append(self)
            return
        for p in self.procs:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
            p.poll()
        if self.mnt:
            for _ in range(20):
                if subprocess.run(["umount", self.mnt], capture_output=True).returncode == 0:
                    break
                time.sleep(0.2)
            (BASE / f"img{self.id}").unlink(missing_ok=True)


def no_swap(cg):
    """Sin esto, llegar al límite de memoria tarda minutos: antes se llena el swap."""
    if (cg / "memory.swap.max").exists():
        (cg / "memory.swap.max").write_text("0")


def expect(target, t, causes, culprit=None):
    return dict(target=target, t=t, causes=[causes] if isinstance(causes, str) else causes, culprit=culprit)


# ───────────────────────── conjunto de ajuste ─────────────────────────

WRITER = """
f = open({path!r}, "ab", buffering=0)
while True:
    f.write(b"x" * {chunk}); time.sleep({dt})
"""
STEADY = "\nlog('ready')\nwhile True: time.sleep(1)\n"


def disk_backup(e):
    m, job = e.disk(), e.word() + ".sh"
    app = e.app(WRITER.format(path=str(m / "data.db"), chunk=4096, dt=0.05).replace("f.write", "\n    f.write"))
    p = e.start(app)
    e.nap()
    j = e.script(job, f"""
        #!/bin/bash
        for i in 1 2 3 4 5 6; do dd if=/dev/zero of={m}/dump.$i bs=1M count=20 2>/dev/null; sleep .1; done
        sleep 1
    """)
    e.start("/bin/sh", "-c", j, via="cron")
    return expect(e.name, e.wait_end(p), "disk_full", job)


def disk_runaway_log(e):
    m, other = e.disk(), e.word()
    p = e.start(e.app(WRITER.format(path=str(m / "q"), chunk=4096, dt=0.05)))
    e.nap()
    e.start(e.app(f"""
f = open({str(m / 'trace.out')!r}, "ab", buffering=0)
while True:
    try: f.write(b"debug " * 5000)
    except OSError: time.sleep(1)
    time.sleep(0.002)
""", other))
    return expect(e.name, e.wait_end(p), "disk_full", other)


def inodes(e):
    m, other = e.disk(inodes=3000), e.word()
    p = e.start(e.app(f"""
n = 0
while True:
    n += 1
    open({str(m)!r} + "/s%d" % (n % 100000), "w").close(); time.sleep(0.05)
"""))
    e.nap()
    e.start(e.app(f"""
os.mkdir({str(m)!r} + "/c")
for i in range(10**6):
    try: open({str(m)!r} + "/c/%d" % i, "w").close()
    except OSError: time.sleep(1)
    if i % 50 == 0: time.sleep(0.01)
""", other))
    return expect(e.name, e.wait_end(p), "inodes_full", other)


def killed_manual(e):
    p = e.start(e.app(STEADY))
    e.nap(1, 3)
    e.sh(f"kill -9 {e.pid_of(p)}; sleep .2")
    return expect(e.name, e.wait_end(p), "killed", "kill|bash")


def killed_by_cron(e):
    p = e.start(e.app(STEADY))
    e.nap(1, 3)
    job = e.word() + ".sh"
    j = e.script(job, f"#!/bin/bash\nsleep .3\npkill -9 -f {e.dir}/{e.name}\nsleep .3\n")
    e.start("/bin/sh", "-c", j, via="cron")
    return expect(e.name, e.wait_end(p), "killed", job)


def term_graceful(e):
    p = e.start(e.app("signal.signal(15, lambda *a: (log('shutting down'), sys.exit(0)))" + STEADY))
    e.nap(1, 3)
    other = e.word()
    e.start(e.app(f"os.kill({e.pid_of(p)}, 15); time.sleep(1)", other))
    return expect(e.name, e.wait_end(p), "killed", other)


def segfault(e):
    p = e.start(e.app("log('ready'); time.sleep(%f)\nimport ctypes; ctypes.string_at(0)" % e.r.uniform(1, 3)))
    return expect(e.name, e.wait_end(p), "crash", e.name)


def abort(e):
    p = e.start(e.app("log('ready'); time.sleep(%f)\nos.abort()" % e.r.uniform(1, 3)))
    return expect(e.name, e.wait_end(p), "crash", e.name)


CFG_APP = """
c = cfg({conf!r})
try: size = int(c["workers"])
except Exception as x:
    {onerr}
    sys.exit(1)
signal.signal(15, lambda *a: sys.exit(0))
while True: time.sleep(1)
"""


def _config(e, onerr, edit, conf=None):
    conf = conf or e.etc / "main.conf"
    conf.parent.mkdir(parents=True, exist_ok=True)
    conf.write_text("workers=4\nmode=fast\n")
    app = e.app(CFG_APP.format(conf=str(conf), onerr=onerr))
    p = e.start(app, conf)
    e.nap(1.5, 3)
    e.sh(edit.format(c=conf))
    e.nap()
    os.kill(e.pid_of(p), 15)
    p.wait()
    p = e.start(app, conf)
    return expect(e.name, e.wait_end(p), "bad_config", str(conf))


def config_logged(e):
    return _config(e, f"log('error: invalid value in', {str(e.etc / 'main.conf')!r}, x)", "sed -i s/workers=4/workers=four/ {c}")


def config_vague(e):
    return _config(e, "log('fatal: startup failed')", "echo workers=x > {c}.new && mv {c}.new {c}")


def config_silent(e):
    return _config(e, "pass", "echo 'mode=slow' > {c}")


def config_deleted(e):
    conf = e.etc / "main.conf"
    conf.parent.mkdir(parents=True, exist_ok=True)
    conf.write_text("workers=4\n")
    app = e.app(CFG_APP.format(conf=str(conf), onerr="pass"))
    p = e.start(app)
    e.nap(1.5, 3)
    e.sh(f"rm {conf}")
    os.kill(e.pid_of(p), 15)
    p.wait()
    p = e.start(app)
    return expect(e.name, e.wait_end(p), "file_missing", str(conf))


def permissions(e):
    conf = e.etc / "main.conf"
    conf.parent.mkdir(parents=True, exist_ok=True)
    conf.write_text("workers=4\n")
    app = e.app(CFG_APP.format(conf=str(conf), onerr="pass"))
    nobody = ["/usr/bin/setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"]
    p = e.start(*nobody, app)
    e.nap(1.5, 3)
    e.sh(f"chmod 600 {conf}")
    os.kill(e.pid_of(p), 15)
    p.wait()
    p = e.start(*nobody, app)
    return expect(e.name, e.wait_end(p), "permissions", str(conf))


def port_conflict(e):
    port, other = e.port(), e.word()
    e.start(e.app(f"s = socket.socket(); s.bind(('0.0.0.0', {port})); s.listen()" + STEADY, other))
    e.nap(0.8, 2)
    p = e.start(e.app(f"s = socket.socket()\ntry: s.bind(('0.0.0.0', {port}))\nexcept OSError as x: {e.r.choice(['log(x)', 'pass'])}; time.sleep(.2); sys.exit(1)"))
    return expect(e.name, e.wait_end(p), "port_conflict", other)


def fd_leak(e):
    p = e.start("/bin/bash", "-c", f"ulimit -n 100; exec {e.app('''
l = []
while True:
    try: l.append(open('/dev/null'))
    except OSError as x: log('error', x); sys.exit(1)
    time.sleep(0.03)
''')}")
    return expect(e.name, e.wait_end(p), "fd_exhaustion", e.name)


def dependency_killed(e):
    port, db = e.port(), e.word()
    d = e.start(e.app(f"s = socket.socket(); s.setsockopt(1, 2, 1); s.bind(('127.0.0.1', {port})); s.listen()\nwhile True: s.accept()[0].close()", db))
    e.nap(1, 2)
    p = e.start(e.app(f"""
while True:
    try: socket.create_connection(('localhost', {port})).close()
    except OSError as x: log('error: backend', x); sys.exit(2)
    time.sleep(0.3)
"""))
    e.nap(1, 2)
    e.sh(f"kill -9 {e.pid_of(d)}; sleep .2")
    return expect(e.name, e.wait_end(p), "dependency_down", db + r".*killed")


def dependency_crashed(e):
    port, db = e.port(), e.word()
    e.start(e.app(f"""
s = socket.socket(); s.setsockopt(1, 2, 1); s.bind(('127.0.0.1', {port})); s.listen(); s.settimeout(.2)
end = time.time() + 3
while time.time() < end:
    try: s.accept()[0].close()
    except OSError: pass
import ctypes; ctypes.string_at(0)
""", db))
    e.nap(1, 1.5)
    p = e.start(e.app(f"""
bad = 0
while bad < 3:
    try: socket.create_connection(('127.0.0.1', {port})).close(); bad = 0
    except OSError: bad += 1
    time.sleep(0.3)
sys.exit(1)
"""))
    return expect(e.name, e.wait_end(p), "dependency_down", db + r".*crash")


def dependency_absent(e):
    port = e.port()
    p = e.start(e.app(f"time.sleep(.5)\nsocket.create_connection(('127.0.0.1', {port}))"))
    return expect(e.name, e.wait_end(p), "dependency_down", str(port))


def memory_limit(e):
    p = e.start("/bin/bash", "-c", f"ulimit -v 300000; exec {e.app('''
l = []
try:
    while True: l.append(bytearray(10 << 20)); time.sleep(0.05)
except MemoryError: l = None; log('fatal: MemoryError'); sys.exit(1)
''')}")
    return expect(e.name, e.wait_end(p), "memory_limit", e.name)


def oom_cgroup(e):
    cg = Path("/sys/fs/cgroup/memory") / f"bbx{e.id}"
    if not Path("/sys/fs/cgroup/memory").exists():
        cg = Path("/sys/fs/cgroup") / f"bbx{e.id}"
    cg.mkdir()
    lim = cg / ("memory.limit_in_bytes" if (cg / "memory.limit_in_bytes").exists() else "memory.max")
    lim.write_text(str(120 << 20))
    no_swap(cg)
    app = e.app("l = []\nwhile True: l.append(bytearray(b'x' * (4 << 20))); time.sleep(0.05)")
    p = e.start("/bin/bash", "-c", f"echo $$ > {cg}/cgroup.procs; exec {app}")
    return expect(e.name, e.wait_end(p), "oom", e.name)


def app_bug(e):
    p = e.start(e.app("log('ready'); time.sleep(%f)\ntry: {}['total']\nexcept KeyError: log('Unhandled exception', traceback.format_exc().replace(chr(10), ' ')); sys.exit(1)" % e.r.uniform(1, 3)))
    return expect(e.name, e.wait_end(p), "app_error", None)


def clean_exit(e):
    p = e.start(e.app("log('ready'); time.sleep(%f); log('done')" % e.r.uniform(1, 3)))
    return expect(e.name, e.wait_end(p), "none")


def silent_exit(e):
    p = e.start(e.app("time.sleep(%f); sys.exit(1)" % e.r.uniform(1, 3)))
    return expect(e.name, e.wait_end(p), "none")


def silent_exit_old_config(e):
    """Cambio en su configuración, pero después arrancó bien: no es la causa."""
    e.etc.mkdir(parents=True, exist_ok=True)
    conf = e.etc / "main.conf"
    conf.write_text("workers=4\n")
    app = e.app(f"cfg({str(conf)!r}); signal.signal(15, lambda *a: sys.exit(0))\nif os.path.exists({str(e.dir / 'die')!r}): time.sleep(.3); sys.exit(1)" + STEADY)
    e.sh(f"echo workers=5 > {conf}")
    e.nap(0.5, 1)
    p = e.start(app)
    e.nap(2, 3)
    os.kill(e.pid_of(p), 15)
    p.wait()
    (e.dir / "die").touch()
    p = e.start(app)
    return expect(e.name, e.wait_end(p), "none")


def healthy(e):
    e.keep = True
    e.start(e.app(STEADY))
    e.nap(2, 3)
    return expect(e.name, time.time(), "none")


AJUSTE = [disk_backup, disk_runaway_log, inodes, killed_manual, killed_by_cron, term_graceful, segfault, abort, config_logged, config_vague,
          config_silent, config_deleted, permissions, port_conflict, fd_leak, dependency_killed, dependency_crashed, dependency_absent,
          memory_limit, oom_cgroup, app_bug, clean_exit, silent_exit, silent_exit_old_config, healthy]


# ───────────────────────── señuelos ─────────────────────────

def decoys(rng, stop):
    """Vida normal de un servidor: cambios inocentes, tareas, caídas ajenas."""
    e = Env(random.Random(rng.random()))
    n = 0
    while not stop.is_set():
        n += 1
        k = rng.randrange(7)
        if k == 0:
            Path("/etc/bbx-bench/motd").write_text(f"hola {n}\n")
        elif k == 1:
            e.sh(f"dd if=/dev/zero of={BASE}/tmp.bin bs=1M count={rng.randrange(2, 12)} 2>/dev/null", via="cron")
        elif k == 2:
            e.start(e.app("time.sleep(.5); import ctypes; ctypes.string_at(0)", e.word()))
        elif k == 3:
            e.sh("sleep 30 & sleep .1; kill -9 $!")
        elif k == 4:
            p = Path("/etc/bbx-bench") / f"{e.word()}.conf"
            p.write_text(f"port={rng.randrange(2000, 9000)}\n")
        elif k == 5:
            e.start(PY, "-c", "import socket\ntry: socket.create_connection(('127.0.0.1', 9))\nexcept OSError: pass")
        else:
            e.sh("cat /noexiste 2>/dev/null; exit 1")
        stop.wait(rng.uniform(0.2, 1.0))
    e.close()


# ───────────────────────── ejecución ─────────────────────────

LAUNCH = """#!/usr/bin/python3
import subprocess, sys, signal
p = subprocess.Popen(sys.argv[1:])
r = p.wait()
sys.exit(r if r >= 0 else 128 - r)
"""


def ask(binary, rec, *args):
    r = subprocess.run([binary, "--dir", str(rec), "--lang", "es", "why", *args, "--json"], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(r.stderr)
    return json.loads(r.stdout)


def judge(x, rep):
    import re
    b = rep["best"]
    got = b["cause"] if b else "none"
    ok = got in x["causes"]
    if ok and b and x["culprit"] and not re.search(x["culprit"], b["culprit"]):
        ok = False
        got += f" (culpable: {b['culprit'][:60]!r})"
    return ok, got


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--only")
    ap.add_argument("--set", default="ajuste", choices=["ajuste", "reserva", "reserva2"])
    ap.add_argument("--bin", default=str(ROOT / "target/release/blackbox"))
    ap.add_argument("--no-ebpf", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    if os.geteuid():
        sys.exit("hace falta root")
    subprocess.run(f"rm -rf {BASE} /etc/bbx-bench", shell=True)
    for d in ("apps", "logs", "bin"):
        (BASE / d).mkdir(parents=True)
    Path("/etc/bbx-bench").mkdir()
    os.chmod(BASE, 0o755)
    for n in ("cron", "sshd", "supervisord"):
        p = BASE / "bin" / n
        p.write_text(LAUNCH)
        p.chmod(0o755)
    if a.set != "ajuste":
        import importlib
        sys.modules["run"] = sys.modules["__main__"]
        pool = importlib.import_module(a.set).POOL
    else:
        pool = AJUSTE
    if a.only:
        pool = [s for s in pool if s.__name__ in a.only.split(",")]
    rec = BASE / "rec"
    log = open(BASE / "recorder.log", "w")
    bb = subprocess.Popen([a.bin, "--dir", str(rec), "record", "--interval", "1000", "--log", f"{BASE}/logs/*.log", *(["--no-ebpf"] if a.no_ebpf else [])], stderr=log)
    # Romper cosas antes de que empiece a grabar no mide nada. Está listo cuando
    # consta la primera muestra.
    began = time.time()
    while True:
        r = subprocess.run([a.bin, "--dir", str(rec), "at", "-0s", "--json"], capture_output=True, text=True)
        if r.returncode == 0 and json.loads(r.stdout)["sampled"]:
            break
        if bb.poll() is not None or time.time() - began > 60:
            sys.exit("el grabador no arranca:\n" + (BASE / "recorder.log").read_text())
        time.sleep(0.2)
    print(f"Grabador listo en {time.time() - began:.1f} s")
    rng = random.Random(a.seed)
    stop = threading.Event()
    noise = threading.Thread(target=decoys, args=(random.Random(a.seed + 1), stop))
    noise.start()
    plan = [pool[i % len(pool)] for i in range(a.n)]
    rng.shuffle(plan)
    rows, broken = [], 0

    def one(i, fn, seed):
        e = Env(random.Random(seed))
        try:
            x = fn(e)
            x["t"] = x["t"] or time.time()
            time.sleep(2.5)
            x.update(i=i, scenario=fn.__name__, seed=seed)
            return x
        finally:
            e.close()

    try:
        with cf.ThreadPoolExecutor(a.jobs) as ex:
            futs = {ex.submit(one, i, fn, rng.random()): fn.__name__ for i, fn in enumerate(plan)}
            for f in cf.as_completed(futs):
                try:
                    rows.append(f.result())
                except Exception as err:
                    broken += 1
                    print(f"  ! {futs[f]}: el escenario no se pudo montar: {err!r}")
    finally:
        stop.set()
        noise.join()
        cpu = Path(f"/proc/{bb.pid}/stat").read_text().rsplit(")", 1)[1].split()
        rss = next(l for l in Path(f"/proc/{bb.pid}/status").read_text().splitlines() if "VmRSS" in l).split()[1]
        bb.send_signal(signal.SIGTERM)
        bb.wait()
        for e in KEPT:
            e.close(force=True)

    # Se pregunta al final, con toda la grabación mezclada.
    stats = collections.defaultdict(lambda: [0, 0])
    sure_wrong = invented = controls = 0
    for x in sorted(rows, key=lambda x: x["i"]):
        rep = ask(a.bin, rec, x["target"], "--at", str(int(x["t"] * 1000)))
        ok, got = judge(x, rep)
        x.update(ok=ok, got=got, confidence=rep["confidence"])
        s = stats[x["scenario"]]
        s[0] += ok
        s[1] += 1
        sure_wrong += (not ok) and rep["confidence"] == "high"
        if x["causes"] == ["none"]:
            controls += 1
            invented += not ok
        if not ok:
            print(f"  ✗ {x['scenario']}: {x['target']} esperado {x['causes']} {x['culprit'] or ''} → {got} [{rep['confidence']}]  --at {int(x['t'] * 1000)}")
    print()
    for k, (g, t) in sorted(stats.items(), key=lambda kv: (kv[1][0] / kv[1][1], kv[0])):
        print(f"  {k:<26} {g}/{t}")
    good, total = sum(r["ok"] for r in rows), len(rows)
    secs = (int(cpu[11]) + int(cpu[12])) / os.sysconf("SC_CLK_TCK")
    print(f"\nAciertos (causa Y culpable): {good}/{total} = {100 * good / max(total, 1):.1f} %")
    print(f"Errores con confianza alta: {sure_wrong}   ·   Causas inventadas en controles: {invented}/{controls}")
    # Sin sondas se mide otra cosa: que no pase inadvertido.
    ebpf = "eBPF: sí" in (BASE / "recorder.log").read_text()
    print(f"eBPF: {'sí' if ebpf else 'no'}   ·   Escenarios sin montar: {broken}")
    print(f"Grabador: {secs:.1f} s de CPU, {int(rss) // 1024} MB")
    if a.out:
        Path(a.out).write_text(json.dumps(dict(seed=a.seed, set=a.set, ebpf=ebpf, broken=broken, total=total, good=good, sure_wrong=sure_wrong, invented=invented, controls=controls, rows=rows), indent=1, ensure_ascii=False))
    subprocess.run("rm -rf /etc/bbx-bench; rmdir /srv/bbx* /sys/fs/cgroup/memory/bbx* 2>/dev/null", shell=True)
    return 0 if good == total and not broken and ebpf != a.no_ebpf else 1


if __name__ == "__main__":
    sys.exit(main())
