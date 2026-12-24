"""Conjunto reservado: averías con otra forma que las de ajuste.

Se escribió después de las reglas. El primer resultado (el honesto) está anotado
en el README; lo que se corrija después ya cuenta como ajuste.
"""
import os, signal, time
from pathlib import Path
from run import PY, STEADY, expect, no_swap


def disk_python_job(e):
    """Lo llena un script de Python con nombre anodino; la víctima usa SQLite."""
    m, job = e.disk(32), e.word() + ".py"
    p = e.start(e.app(f"""
import sqlite3
c = sqlite3.connect({str(m / 'x.db')!r}); c.execute("create table t(a)")
while True:
    try: c.execute("insert into t values (?)", ("y" * 20000,)); c.commit()
    except sqlite3.Error as x: log("db error:", x); sys.exit(1)
    time.sleep(0.05)
"""))
    e.nap(1, 2)
    j = e.script(job, f"""
        import time
        with open("{m}/out.csv", "w") as f:
            try:
                while True: f.write("1,2,3\\n" * 50000); f.flush(); time.sleep(0.01)
            except OSError: time.sleep(3)
    """)
    e.start("/bin/sh", "-c", f"{PY} {j} 2>&1 | head", via="cron")
    return expect(e.name, e.wait_end(p), "disk_full", job)


def disk_many_copies(e):
    """Cientos de `cp` cortos: ninguno por separado parece culpable."""
    m, job = e.disk(), e.word()
    p = e.start(e.app(f"""
while True:
    with open({str(m)!r} + "/state", "a") as f: f.write("z" * 9000)
    time.sleep(0.05)
"""))
    e.nap()
    src = e.dir / "src.bin"
    src.write_bytes(os.urandom(400_000))
    j = e.script(job, f"#!/bin/bash\nfor i in $(seq 1 400); do cp {src} {m}/c$i 2>/dev/null; done; sleep 2\n")
    e.sh(f"{j}")
    return expect(e.name, e.wait_end(p), "disk_full", job)


def worker_hits_error(e):
    """El error lo sufre un hijo; muere el padre."""
    port, other = e.port(), e.word()
    e.start(e.app(f"s = socket.create_server(('127.0.0.1', {port}))" + STEADY, other))
    e.nap(1, 1.5)
    p = e.start(e.app(f"""
pid = os.fork()
if pid == 0:
    s = socket.socket()
    try: s.bind(('127.0.0.1', {port}))
    except OSError: os._exit(7)
os.waitpid(pid, 0); time.sleep(.3); sys.exit(1)
"""))
    return expect(e.name, e.wait_end(p), "port_conflict", other)


def port_changed_in_config(e):
    """Raíz: alguien cambió el puerto a uno ocupado. Vale cualquiera de los dos eslabones."""
    a, b, other = e.port(), e.port(), e.word()
    e.start(e.app(f"s = socket.create_server(('127.0.0.1', {b}))" + STEADY, other))
    e.etc.mkdir(parents=True, exist_ok=True)
    c = e.etc / "server.ini"
    c.write_text(f"port={a}\n")
    app = e.app("s = socket.socket(); s.setsockopt(1, 2, 1); signal.signal(15, lambda *a: sys.exit(0))\ns.bind(('127.0.0.1', int(cfg(sys.argv[1])['port']))); s.listen()" + STEADY)
    p = e.start(app, c)
    e.nap(1.5, 2)
    e.sh(f"sed -i s/{a}/{b}/ {c}")
    os.kill(e.pid_of(p), 15)
    p.wait()
    p = e.start(app, c)
    return expect(e.name, e.wait_end(p), ["port_conflict", "bad_config"], other + "|server.ini")


def chain_of_three(e):
    """A cae porque cayó B, que cayó porque mataron a C."""
    pc, pb, b, c = e.port(), e.port(), e.word(), e.word()
    srv = "import threading\ndef serve(p):\n    s = socket.create_server(('127.0.0.1', p))\n    while True: s.accept()[0].close()\nthreading.Thread(target=serve, args=(%d,), daemon=True).start()\n"
    cli = "time.sleep(.5)\nwhile True:\n    try: socket.create_connection(('127.0.0.1', %d)).close()\n    except OSError: os._exit(3)\n    time.sleep(.3)\n"
    pc_ = e.start(e.app(srv % pc + STEADY, c))
    e.nap(0.5, 0.8)
    e.start(e.app(srv % pb + cli % pc, b))
    e.nap(0.5, 0.8)
    p = e.start(e.app(cli % pb))
    e.nap(1.5, 2)
    os.kill(e.pid_of(pc_), signal.SIGKILL)
    return expect(e.name, e.wait_end(p), "dependency_down", b + ".*" + c + ".*killed")


def script_edited(e):
    """Un despliegue rompe el programa: cambia el código, no la configuración."""
    app = e.app("signal.signal(15, lambda *a: sys.exit(0))" + STEADY)
    p = e.start(app)
    e.nap(1.5, 2.5)
    e.sh(f"sed -i 's/^log(.ready.)/raise SystemExit(4)/' {app}")
    os.kill(e.pid_of(p), 15)
    p.wait()
    p = e.start(app)
    return expect(e.name, e.wait_end(p), ["bad_config", "binary_changed"], e.name)


def module_removed(e):
    """Falta un módulo que el programa importa."""
    mod = "lib" + e.word()
    lib = e.dir / "vendor"
    lib.mkdir(exist_ok=True)
    (lib / f"{mod}.py").write_text("x = 1\n")
    app = e.app(f"sys.path.insert(0, {str(lib)!r}); sys.dont_write_bytecode = True; signal.signal(15, lambda *a: sys.exit(0))\ntry: import {mod}\nexcept ImportError as x: log('ImportError:', x); sys.exit(1)" + STEADY)
    p = e.start(app)
    e.nap(1, 2)
    (lib / f"{mod}.py").unlink()
    os.kill(e.pid_of(p), 15)
    p.wait()
    p = e.start(app)
    return expect(e.name, e.wait_end(p), ["file_missing", "app_error"], None)


def slow_leak_fd(e):
    """Fuga de conexiones; el programa no registra nada."""
    port = e.port()
    p = e.start("/bin/bash", "-c", f"ulimit -n 80; exec {e.app(f'''
s = socket.create_server(('127.0.0.1', {port})); l = []
while True:
    try: l.append(socket.create_connection(('127.0.0.1', {port})))
    except OSError: sys.exit(1)
    time.sleep(0.02)
''')}")
    return expect(e.name, e.wait_end(p), "fd_exhaustion", e.name)


def thread_limit(e):
    app = e.app("""
import threading
while True:
    try: threading.Thread(target=time.sleep, args=(60,), daemon=True).start()
    except RuntimeError: os._exit(1)
    time.sleep(0.01)
""")
    # Límite por usuario: uno propio para no afectar a nadie.
    uid = 40000 + e.id
    p = e.start("/bin/bash", "-c", f"ulimit -u 25; exec setpriv --reuid={uid} --clear-groups {app}")
    return expect(e.name, e.wait_end(p), "process_limit", e.name)


def restarted_by_hand(e):
    """Lo paran con TERM desde un script de despliegue lanzado por SSH."""
    p = e.start(e.app(STEADY))
    e.nap(1, 2)
    job = e.word() + ".sh"
    j = e.script(job, f"#!/bin/bash\nsleep .2\nkill $(pgrep -f {e.dir}/{e.name}$ | tail -1)\nsleep .5\n")
    e.start(j, via="sshd")
    return expect(e.name, e.wait_end(p), "killed", job)


def oom_neighbour(e):
    """Un vecino se come la memoria del grupo y matan a otro."""
    v1 = Path("/sys/fs/cgroup/memory")
    cg = (v1 if v1.exists() else v1.parent) / f"bbx{e.id}"
    cg.mkdir()
    lim = cg / ("memory.limit_in_bytes" if v1.exists() else "memory.max")
    lim.write_text(str(160 << 20))
    no_swap(cg)
    other = e.word()
    run = f"echo $$ > {cg}/cgroup.procs; "
    # Los dos valores se fijan: en un ejecutor de CI se heredan 500 y moriría el vecino.
    p = e.start("/bin/bash", "-c", f"{run} echo 900 > /proc/self/oom_score_adj; exec {e.app('l = bytearray(b"x" * (30 << 20))' + STEADY)}")
    e.nap(1.5, 2)
    e.start("/bin/bash", "-c", f"{run} echo 0 > /proc/self/oom_score_adj; exec {e.app('''
l = []
while True:
    l.append(bytearray(b"x" * (3 << 20))); time.sleep(0.05)
''', other)}")
    return expect(e.name, e.wait_end(p), "oom", other)


def remote_refused(e):
    """La base de datos está en otra máquina (otra IP) y rechaza la conexión."""
    port = e.port()
    ip = os.popen("hostname -I").read().split()[0]
    p = e.start(e.app(f"time.sleep(1)\ntry: socket.create_connection(({ip!r}, {port}), 3)\nexcept OSError as x: log('cannot reach database', x); sys.exit(1)"))
    return expect(e.name, e.wait_end(p), "dependency_down", str(port))


def probes_ports_then_dies(e):
    """Prueba un puerto ocupado, usa el siguiente y MUCHO después muere en silencio."""
    a, b = e.port(), e.port()
    e.start(e.app(f"s = socket.create_server(('127.0.0.1', {a}))" + STEADY, e.word()))
    e.nap(0.5, 1)
    p = e.start(e.app(f"""
for q in ({a}, {b}):
    try: s = socket.create_server(('127.0.0.1', q)); break
    except OSError: pass
time.sleep(17); sys.exit(1)
"""))
    return expect(e.name, e.wait_end(p), "none")


def innocent_enospc(e):
    """Otro disco está lleno, pero no tiene nada que ver con este fallo."""
    m = e.disk(24)
    e.sh(f"dd if=/dev/zero of={m}/fill bs=1M 2>/dev/null")
    p = e.start(e.app("time.sleep(1.5); sys.exit(1)"))
    return expect(e.name, e.wait_end(p), "none")


def reload_breaks(e):
    """Vuelve a leer la configuración en caliente y revienta."""
    e.etc.mkdir(parents=True, exist_ok=True)
    c = e.etc / "rules.yaml"
    c.write_text("limit=10\n")
    p = e.start(e.app(f"""
while True:
    try: int(cfg({str(c)!r})["limit"])
    except (ValueError, KeyError) as x: log("reload failed:", x); sys.exit(1)
    time.sleep(0.5)
"""))
    e.nap(2, 3)
    e.sh(f"echo limit=ten > {c}")
    return expect(e.name, e.wait_end(p), "bad_config", "rules.yaml")


POOL = [disk_python_job, disk_many_copies, worker_hits_error, port_changed_in_config, chain_of_three, script_edited, module_removed,
           slow_leak_fd, thread_limit, restarted_by_hand, oom_neighbour, remote_refused, probes_ports_then_dies, innocent_enospc, reload_breaks]
