"""Segundo conjunto reservado, escrito con las reglas ya cerradas.

Averías con mecanismos o lenguajes que no aparecen en los otros dos.
El resultado de la PRIMERA ejecución es el que se publica en el README.
"""
import os, signal, time
from pathlib import Path
from run import PY, STEADY, expect, no_swap


def bash_daemon_missing_env(e):
    """Demonio en bash que lee su configuración con `source`; la vacían."""
    c = e.dir / "env.sh"
    c.write_text("export QUEUE=main\n")
    app = e.script(e.name, f"""
        #!/bin/bash
        trap 'exit 0' TERM
        source {c}
        [ -n "$QUEUE" ] || exit 3
        while :; do sleep 0.2; done
    """)
    p = e.start(app)
    e.nap(1.5, 2.5)
    e.sh(f": > {c}")
    os.kill(e.pid_of(p), 15)
    p.wait()
    p = e.start(app)
    # El programa no nombra el archivo en su línea de órdenes ni en un log.
    return expect(e.name, e.wait_end(p), ["bad_config", "none"], "env.sh")


def fallocate_fills(e):
    m, other = e.disk(), e.word()
    p = e.start(e.app(f"""
f = open({str(m / 'journal')!r}, "ab", buffering=0)
while True:
    f.write(b"j" * 8192); time.sleep(0.05)
"""))
    e.nap(1, 2)
    e.start(e.app(f"""
fd = os.open({str(m / 'reserve.img')!r}, os.O_CREAT | os.O_WRONLY); n = 0
while True:
    try: os.posix_fallocate(fd, n, 1 << 20); n += 1 << 20
    except OSError: time.sleep(5)
""", other))
    return expect(e.name, e.wait_end(p), "disk_full", other)


def self_inflicted_disk(e):
    """El propio servicio llena su disco."""
    m = e.disk(24)
    p = e.start(e.app(f"""
f = open({str(m / 'cache')!r}, "wb", buffering=0)
while True: f.write(b"c" * 200000); time.sleep(0.01)
"""))
    return expect(e.name, e.wait_end(p), "disk_full", e.name)


def config_dir_renamed(e):
    e.etc.mkdir(parents=True, exist_ok=True)
    c = e.etc / "routes.json"
    c.write_text("{}\n")
    app = e.app(f"signal.signal(15, lambda *a: sys.exit(0))\ntry: open({str(c)!r})\nexcept OSError as x: log('cannot load routes:', x); sys.exit(1)" + STEADY)
    p = e.start(app)
    e.nap(1.5, 2.5)
    e.sh(f"mv {c} {c}.bak")
    os.kill(e.pid_of(p), 15)
    p.wait()
    p = e.start(app)
    return expect(e.name, e.wait_end(p), "file_missing", "routes.json")


def killed_by_python_watchdog(e):
    """Un vigilante casero mata al que considera colgado."""
    p = e.start(e.app(STEADY))
    e.nap(1, 1.5)
    dog = e.word() + ".py"
    d = e.script(dog, f"import os, time\ntime.sleep(1)\nos.kill({e.pid_of(p)}, 6)\ntime.sleep(2)\n")
    e.start(PY, d)
    return expect(e.name, e.wait_end(p), "killed", dog)


def hup_kills(e):
    p = e.start(e.app(STEADY))
    e.nap(1, 2)
    job = e.word()
    e.start(e.script(job, f"#!/bin/bash\nsleep .3; kill -HUP {e.pid_of(p)}; sleep .5\n"), via="cron")
    return expect(e.name, e.wait_end(p), "killed", job)


def port_same_program_twice(e):
    """Arrancan dos copias: la segunda choca con la primera."""
    port = e.port()
    app = e.app(f"s = socket.socket(); s.bind(('0.0.0.0', {port})); s.listen()" + STEADY)
    e.start(app)
    e.nap(1, 2)
    p = e.start(app)
    return expect(e.name, e.wait_end(p), "port_conflict", e.name)


def dependency_oom(e):
    """La dependencia muere por memoria; el cliente cae después."""
    port, db = e.port(), e.word()
    v1 = Path("/sys/fs/cgroup/memory")
    cg = (v1 if v1.exists() else v1.parent) / f"bbx{e.id}"
    cg.mkdir()
    (cg / ("memory.limit_in_bytes" if v1.exists() else "memory.max")).write_text(str(100 << 20))
    no_swap(cg)
    srv = e.app(f"""
s = socket.create_server(('127.0.0.1', {port})); s.settimeout(0.05); l = []
while True:
    try: s.accept()[0].close()
    except OSError: pass
    l.append(bytearray(b"x" * (1 << 20)))
""", db)
    e.start("/bin/bash", "-c", f"echo $$ > {cg}/cgroup.procs; exec {srv}")
    time.sleep(1)
    p = e.start(e.app(f"""
while True:
    try: socket.create_connection(('127.0.0.1', {port})).close()
    except OSError as x: log("upstream unavailable", x); sys.exit(1)
    time.sleep(0.2)
"""))
    return expect(e.name, e.wait_end(p), "dependency_down", db + ".*oom")


def two_changes_one_guilty(e):
    """Tocan dos archivos de su configuración; el log señala a uno."""
    e.etc.mkdir(parents=True, exist_ok=True)
    a, b = e.etc / "limits.conf", e.etc / "network.conf"
    a.write_text("n=1\n")
    b.write_text("n=1\n")
    app = e.app(f"""
signal.signal(15, lambda *a: sys.exit(0))
for f in ({str(a)!r}, {str(b)!r}):
    try: int(cfg(f)["n"])
    except ValueError: log("syntax error in", os.path.basename(f)); sys.exit(1)
""" + STEADY)
    p = e.start(app)
    e.nap(1.5, 2.5)
    e.sh(f"echo n=uno > {a}")
    e.nap(0.4, 0.8)
    e.sh(f"echo n=2 > {b}")
    os.kill(e.pid_of(p), 15)
    p.wait()
    p = e.start(app)
    return expect(e.name, e.wait_end(p), "bad_config", "limits.conf")


def slow_death_after_refused(e):
    """Falla una conexión opcional, sigue 15 s y muere por un fallo propio."""
    port = e.port()
    p = e.start(e.app(f"""
try: socket.create_connection(('127.0.0.1', {port}))
except OSError: pass
time.sleep(15)
log("Unhandled exception: division by zero"); sys.exit(1)
"""))
    return expect(e.name, e.wait_end(p), "app_error")


def silent_after_neighbour_dies(e):
    """Muere un vecino sin relación un instante antes. No hay que culparlo."""
    n = e.start(e.app(STEADY, e.word()))
    p = e.start(e.app("time.sleep(2.5); sys.exit(1)"))
    time.sleep(2)
    os.kill(e.pid_of(n), signal.SIGKILL)
    return expect(e.name, e.wait_end(p), "none")


def cwd_config_relative(e):
    """Configuración con ruta relativa en la línea de órdenes."""
    c = e.dir / "settings.toml"
    c.write_text("level=3\n")
    app = e.app("signal.signal(15, lambda *a: sys.exit(0)); int(cfg(sys.argv[2])['level'])" + STEADY)
    p = e.start(app, "--config", "settings.toml", cwd=e.dir)
    e.nap(1.5, 2.5)
    e.sh(f"echo level=high > {c}")
    os.kill(e.pid_of(p), 15)
    p.wait()
    p = e.start(app, "--config", "settings.toml", cwd=e.dir)
    return expect(e.name, e.wait_end(p), "bad_config", "settings.toml")


POOL = [bash_daemon_missing_env, fallocate_fills, self_inflicted_disk, config_dir_renamed, killed_by_python_watchdog, hup_kills,
        port_same_program_twice, dependency_oom, two_changes_one_guilty, slow_death_after_refused, silent_after_neighbour_dies, cwd_config_relative]
