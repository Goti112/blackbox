// SPDX-License-Identifier: GPL-2.0
// Sondas de blackbox. Autocontenido: no necesita libbpf ni vmlinux.h.
// Los accesos a estructuras del kernel usan CO-RE, así que el mismo objeto
// sirve para distintas versiones siempre que haya BTF.
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef int s32;
typedef long long s64;

#define SEC(n) __attribute__((section(n), used))
#define INLINE static __attribute__((always_inline))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) typeof(val) *name
#define CORE __attribute__((preserve_access_index))

enum { MAP_HASH = 1, MAP_PERCPU_ARRAY = 6, MAP_LRU_HASH = 9, MAP_RINGBUF = 27 };

static void *(*bpf_map_lookup_elem)(void *, const void *) = (void *)1;
static long (*bpf_map_update_elem)(void *, const void *, const void *, u64) = (void *)2;
static long (*bpf_map_delete_elem)(void *, const void *) = (void *)3;
static u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *, u32) = (void *)16;
static u64 (*bpf_get_current_task)(void) = (void *)35;
struct task_struct;
static struct task_struct *(*bpf_get_current_task_btf)(void) = (void *)158;
static long (*bpf_probe_read_user)(void *, u32, const void *) = (void *)112;
static long (*bpf_probe_read_kernel)(void *, u32, const void *) = (void *)113;
static long (*bpf_probe_read_user_str)(void *, u32, const void *) = (void *)114;
static long (*bpf_probe_read_kernel_str)(void *, u32, const void *) = (void *)115;
static void *(*bpf_ringbuf_reserve)(void *, u64, u64) = (void *)131;
static void (*bpf_ringbuf_submit)(void *, u64) = (void *)132;

#define READ(dst, src) \
    bpf_probe_read_kernel(&(dst), sizeof(dst), __builtin_preserve_access_index(&(src)))

struct signal_struct { struct { int counter; } live; } CORE;
struct mm_struct { unsigned long arg_start, arg_end; } CORE;
struct kuid { u32 val; } CORE;
struct super_block { u32 s_dev; } CORE;
struct inode { u16 i_mode; struct super_block *i_sb; } CORE;
struct file { struct inode *f_inode; } CORE;
struct fdtable { unsigned int max_fds; struct file **fd; } CORE;
struct files_struct { struct fdtable *fdt; } CORE;
struct kernfs_node { const char *name; } CORE;
struct cgroup_subsys_state { struct cgroup_subsys_state *parent; } CORE;
struct cgroup { struct cgroup_subsys_state self; struct kernfs_node *kn; } CORE;
struct css_set { struct cgroup *dfl_cgrp; } CORE;
struct ns_common { unsigned int inum; } CORE;
struct net { struct ns_common ns; } CORE;
struct nsproxy { struct net *net_ns; } CORE;
typedef struct { struct net *net; } CORE possible_net_t;
struct sock_common { possible_net_t skc_net; } CORE;
struct sock { struct sock_common __sk_common; } CORE;
struct task_struct {
    int tgid;
    int exit_code;
    struct task_struct *real_parent;
    struct signal_struct *signal;
    struct mm_struct *mm;
    struct files_struct *files;
    struct kuid loginuid;
    struct css_set *cgroups;
    struct nsproxy *nsproxy;
} CORE;
#if defined(__TARGET_ARCH_x86)
struct pt_regs { unsigned long r10, dx, si, di, orig_ax; } CORE;
#define ARG4(r) (r)->r10
#define SYSCALL_NR(d, r) d = (r)->orig_ax
#define NR_clone 56
#define NR_clone3 435
#define NR_fork 57
#define ARG1(r) (r)->di
#define ARG2(r) (r)->si
#define ARG3(r) (r)->dx
#define NR_write 1
#define NR_pwrite64 18
#define NR_writev 20
#define NR_pwritev 296
#define NR_pwritev2 328
#define NR_sendfile 40
#define NR_copy_file_range 326
#define NR_splice 275
#define NR_fallocate 285
#define NR_openat 257
#define NR_open 2
#define NR_openat2 437
#define NR_execve 59
#define NR_bind 49
#elif defined(__TARGET_ARCH_arm64)
struct pt_regs { u64 regs[31]; u64 orig_x0; s32 syscallno; } CORE;
#define ARG4(r) (r)->regs[3]
#define SYSCALL_NR(d, r) d = (r)->syscallno
#define NR_clone 220
#define NR_clone3 435
#define NR_fork -2
#define ARG1(r) (r)->orig_x0 // x0 ya contiene el valor devuelto
#define ARG2(r) (r)->regs[1]
#define ARG3(r) (r)->regs[2]
#define NR_write 64
#define NR_pwrite64 68
#define NR_writev 66
#define NR_pwritev 70
#define NR_pwritev2 287
#define NR_sendfile 71
#define NR_copy_file_range 285
#define NR_splice 76
#define NR_fallocate 47
#define NR_openat 56
#define NR_open -1
#define NR_openat2 437
#define NR_execve 221
#define NR_bind 200
#endif

enum { EV_EXEC = 1, EV_EXIT, EV_SIGNAL, EV_OOM, EV_SOCK, EV_ERR };

// Una sola forma de evento, fija y sin huecos: Rust la lee con el mismo layout.
struct event {
    u64 ts;
    u32 kind;
    u32 pid;    // sujeto (quien ejecuta, muere, recibe la señal o falla)
    u32 ppid;
    u32 uid;
    u32 loginuid;
    s32 a;      // exit_code | señal | estado viejo | errno
    s32 b;      // - | pid emisor | estado nuevo | nº de syscall
    u32 n;      // contador (EV_ERR) o longitud de data
    u16 sport;
    u16 dport;
    u16 family;
    u16 pad;
    u8 addr[16];
    char comm[16];
    char data[256]; // cmdline (separada por \0) o ruta
    char cg[80];    // último tramo del cgroup: nginx.service, docker-<id>.scope
    u32 netns;      // EV_SOCK y bind fallido: espacio de red
    u32 pad2;
};

struct { __uint(type, MAP_RINGBUF); __uint(max_entries, 4 << 20); } EVENTS SEC(".maps");
struct { __uint(type, MAP_PERCPU_ARRAY); __uint(max_entries, 1); __type(key, u32); __type(value, u64); } DROPS SEC(".maps");

struct wkey { u32 pid; u32 dev; };
struct wval { u64 bytes; u64 creates; char comm[16]; };
struct { __uint(type, MAP_LRU_HASH); __uint(max_entries, 8192); __type(key, struct wkey); __type(value, struct wval); } WRITES SEC(".maps");

struct ekey { u32 pid; u16 nr; u16 err; };
struct eval { u64 last; u32 count; u32 pad; };
struct { __uint(type, MAP_LRU_HASH); __uint(max_entries, 8192); __type(key, struct ekey); __type(value, struct eval); } ERRS SEC(".maps");

// Última apertura fallida de cada proceso: se emite solo si acaba mal.
struct lastopen { u64 ts; s32 err; u32 pad; char path[200]; };
struct { __uint(type, MAP_LRU_HASH); __uint(max_entries, 4096); __type(key, u32); __type(value, struct lastopen); } LASTOPEN SEC(".maps");
struct { __uint(type, MAP_PERCPU_ARRAY); __uint(max_entries, 1); __type(key, u32); __type(value, struct lastopen); } SCRATCH SEC(".maps");

// Dueño de cada socket saliente: el cierre suele llegar fuera de su contexto.
struct { __uint(type, MAP_LRU_HASH); __uint(max_entries, 8192); __type(key, u64); __type(value, u32); } SOCKPID SEC(".maps");

INLINE struct event *ev_new(u32 kind) {
    struct event *e = bpf_ringbuf_reserve(&EVENTS, sizeof(*e), 0);
    if (!e) {
        u32 z = 0;
        u64 *d = bpf_map_lookup_elem(&DROPS, &z);
        if (d) *d += 1;
        return 0;
    }
    __builtin_memset(e, 0, __builtin_offsetof(struct event, data));
    e->data[0] = 0;
    e->netns = e->pad2 = 0;
    e->cg[0] = 0; // el anillo reutiliza memoria: que no queden restos
    e->ts = bpf_ktime_get_ns();
    e->kind = kind;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = (u32)bpf_get_current_uid_gid();
    e->loginuid = -1;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    return e;
}

INLINE void fill_task(struct event *e, struct task_struct *t) {
    struct task_struct *p = 0;
    READ(p, t->real_parent);
    if (p) READ(e->ppid, p->tgid);
    if (__builtin_preserve_field_info(t->loginuid, 2 /* existe */))
        READ(e->loginuid, t->loginuid.val);
}

// Se toma aquí porque un servicio que falla al arrancar vive milisegundos: cuando
// el grabador mirase /proc ya no estaría.
INLINE void cgroup_name(struct event *e, struct cgroup *c) {
    struct kernfs_node *kn = 0;
    const char *name = 0;
    if (c) READ(kn, c->kn);
    if (kn) READ(name, kn->name);
    if (name) bpf_probe_read_kernel_str(e->cg, sizeof(e->cg), name);
}

INLINE void fill_cgroup(struct event *e, struct task_struct *t) {
    struct css_set *cs = 0;
    struct cgroup *c = 0;
    struct cgroup_subsys_state *up = 0;
    READ(cs, t->cgroups);
    if (cs) READ(c, cs->dfl_cgrp);
    cgroup_name(e, c);
    // Podman con crun: libpod-<id>.scope/container. El nombre útil es el de arriba.
    static const char sub[] = "container";
    for (int i = 0; i < (int)sizeof(sub); i++)
        if (e->cg[i] != sub[i]) return;
    READ(up, c->self.parent);
    cgroup_name(e, (struct cgroup *)up); // self es el primer campo de cgroup
}

INLINE void fill_net(struct event *e, struct net *n) {
    if (n) READ(e->netns, n->ns.inum);
}

SEC("tracepoint/sched/sched_process_exec")
int bb_exec(void *ctx) {
    struct event *e = ev_new(EV_EXEC);
    if (!e) return 0;
    struct task_struct *t = (void *)bpf_get_current_task();
    fill_task(e, t);
    fill_cgroup(e, t);
    struct mm_struct *mm = 0;
    unsigned long a = 0, z = 0;
    READ(mm, t->mm);
    if (mm) {
        READ(a, mm->arg_start);
        READ(z, mm->arg_end);
        u64 len = z - a;
        if (z > a) {
            if (len > 255) len = 255;
            if (bpf_probe_read_user(e->data, len & 255, (void *)a) == 0) e->n = len;
        }
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int bb_exit(void *ctx) {
    struct task_struct *t = (void *)bpf_get_current_task();
    struct signal_struct *s = 0;
    int live = 0, code = 0;
    READ(s, t->signal);
    READ(live, s->live.counter);
    if (live != 0) return 0; // quedan hilos vivos: el proceso no ha muerto
    READ(code, t->exit_code);
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct event *e = ev_new(EV_EXIT);
    if (e) {
        fill_task(e, t);
        fill_cgroup(e, t);
        e->a = code;
        struct lastopen *lo = code ? bpf_map_lookup_elem(&LASTOPEN, &pid) : 0;
        if (lo) {
            e->b = lo->err;
            e->n = bpf_probe_read_kernel(e->data, sizeof(lo->path), lo->path) == 0;
            e->data[sizeof(lo->path) - 1] = 0;
        }
        bpf_ringbuf_submit(e, 0);
    }
    bpf_map_delete_elem(&LASTOPEN, &pid);
    return 0;
}

struct tp_signal { u64 pad; s32 sig, err, code; char comm[16]; s32 pid, group, result; };
SEC("tracepoint/signal/signal_generate")
int bb_signal(struct tp_signal *c) {
    int s = c->sig;
    // HUP INT QUIT ILL ABRT BUS FPE KILL SEGV TERM STOP
    u64 mask = 1ull << 1 | 1ull << 2 | 1ull << 3 | 1ull << 4 | 1ull << 6 | 1ull << 7 | 1ull << 8 | 1ull << 9 | 1ull << 11 | 1ull << 15 | 1ull << 19;
    if (s < 1 || s > 31 || !(mask >> s & 1)) return 0;
    struct event *e = ev_new(EV_SIGNAL);
    if (!e) return 0;
    struct task_struct *t = (void *)bpf_get_current_task();
    fill_task(e, t); // ppid/loginuid son del emisor
    e->b = e->pid;
    e->pid = c->pid;
    e->a = s;
    e->n = c->code; // 0 = kill() de usuario; >0 = generada por el kernel
    bpf_ringbuf_submit(e, 0);
    return 0;
}

struct tp_oom { u64 pad; s32 pid; };
SEC("tracepoint/oom/mark_victim")
int bb_oom(struct tp_oom *c) {
    struct event *e = ev_new(EV_OOM);
    if (!e) return 0;
    e->b = e->pid; // quien pedía memoria
    e->pid = c->pid;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

struct tp_sock {
    u64 pad; u64 sk; s32 oldst, newst; u16 sport, dport, family, proto;
    u8 s4[4], d4[4], s6[16], d6[16];
};
enum { ST_ESTAB = 1, ST_SYN_SENT = 2, ST_CLOSE = 7, ST_LISTEN = 10 };
SEC("tracepoint/sock/inet_sock_set_state")
int bb_sock(struct tp_sock *c) {
    if (c->proto != 6) return 0;
    u64 sk = c->sk;
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    int o = c->oldst, n = c->newst;
    if (n == ST_SYN_SENT) {
        bpf_map_update_elem(&SOCKPID, &sk, &pid, 0);
        return 0;
    }
    if (o == ST_SYN_SENT && n == ST_ESTAB) {
        bpf_map_delete_elem(&SOCKPID, &sk);
        return 0;
    }
    int failed = o == ST_SYN_SENT && n == ST_CLOSE;
    if (!failed && n != ST_LISTEN && o != ST_LISTEN) return 0;
    if (failed) {
        u32 *owner = bpf_map_lookup_elem(&SOCKPID, &sk);
        if (owner) pid = *owner;
        bpf_map_delete_elem(&SOCKPID, &sk);
    }
    struct event *e = ev_new(EV_SOCK);
    if (!e) return 0;
    e->pid = pid;
    e->a = o;
    e->b = n;
    e->sport = c->sport;
    e->dport = c->dport;
    e->family = c->family;
    if (c->family == 2) bpf_probe_read_kernel(e->addr, 4, failed ? c->d4 : c->s4);
    else bpf_probe_read_kernel(e->addr, 16, failed ? c->d6 : c->s6);
    struct sock *s = (void *)sk;
    struct net *net = 0;
    if (__builtin_preserve_field_info(s->__sk_common.skc_net.net, 2 /* existe */))
        READ(net, s->__sk_common.skc_net.net);
    fill_net(e, net);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// Dispositivo del archivo normal abierto en `fd`; 0 si no lo es.
// Con punteros BTF el verificador permite leer directamente, sin llamar a
// bpf_probe_read: esto se ejecuta en cada escritura de la máquina.
INLINE u32 fd_dev(struct task_struct *t, u32 fd) {
    struct fdtable *ft = t->files->fdt;
    if (fd >= ft->max_fds) return 0;
    struct file *f = 0;
    struct inode *in = 0;
    struct super_block *sb = 0;
    u16 mode = 0;
    u32 dev = 0;
    bpf_probe_read_kernel(&f, sizeof(f), ft->fd + fd);
    if (!f) return 0;
    READ(in, f->f_inode);
    if (!in) return 0;
    READ(mode, in->i_mode);
    if ((mode & 0170000) != 0100000) return 0;
    READ(sb, in->i_sb);
    if (!sb) return 0;
    READ(dev, sb->s_dev);
    return dev;
}

INLINE void count_write(struct task_struct *t, u32 fd, u64 bytes, u64 creates) {
    struct wkey k = { .pid = bpf_get_current_pid_tgid() >> 32, .dev = fd_dev(t, fd) };
    if (!k.dev) return;
    struct wval *v = bpf_map_lookup_elem(&WRITES, &k);
    if (v) {
        __sync_fetch_and_add(&v->bytes, bytes);
        __sync_fetch_and_add(&v->creates, creates);
        return;
    }
    struct wval nv = { .bytes = bytes, .creates = creates };
    bpf_get_current_comm(nv.comm, sizeof(nv.comm));
    bpf_map_update_elem(&WRITES, &k, &nv, 0);
}

INLINE int is_open(long nr) { return nr == NR_openat || nr == NR_open || nr == NR_openat2; }

INLINE void failed_open(struct pt_regs *regs, long nr, long ret) {
    const char *upath = 0;
    if (nr == NR_open || nr == NR_execve) upath = (typeof(upath))ARG1(regs);
    else upath = (typeof(upath))ARG2(regs);
    u32 z = 0, pid = bpf_get_current_pid_tgid() >> 32;
    struct lastopen *lo = bpf_map_lookup_elem(&SCRATCH, &z);
    if (!lo) return;
    lo->ts = bpf_ktime_get_ns();
    lo->err = -ret;
    lo->path[0] = 0;
    bpf_probe_read_user_str(lo->path, sizeof(lo->path), upath);
    bpf_map_update_elem(&LASTOPEN, &pid, lo, 0);
}

// Errores que delatan un recurso agotado o un permiso roto. EAGAIN, ENOENT y
// compañía son funcionamiento normal y no se registran.
INLINE int interesting(int err, long nr) {
    switch (err) {
    case 28: case 122: // ENOSPC EDQUOT
    case 24: case 23:  // EMFILE ENFILE
    case 12: case 5: case 30: // ENOMEM EIO EROFS
        return 1;
    case 98: return nr == NR_bind; // EADDRINUSE
    case 13: return is_open(nr) || nr == NR_execve || nr == NR_bind;
    case 11: return nr == NR_clone || nr == NR_clone3 || nr == NR_fork; // sin hueco para procesos
    }
    return 0;
}

// Descriptor de salida de las llamadas que escriben; -1 si no es una de ellas.
INLINE long out_fd(long nr, struct pt_regs *regs) {
    unsigned long fd = -1;
    switch (nr) {
    case NR_write: case NR_pwrite64: case NR_writev: case NR_pwritev:
    case NR_pwritev2: case NR_sendfile: case NR_fallocate:
        fd = (typeof(fd))ARG1(regs); break;
    case NR_copy_file_range: case NR_splice:
        fd = (typeof(fd))ARG3(regs); break;
    }
    return (long)(int)fd;
}

SEC("tp_btf/sys_exit")
int bb_sysexit(u64 *ctx) {
    struct pt_regs *regs = (void *)ctx[0];
    long ret = (long)ctx[1];
    long nr = -1;
    if (ret >= 0) {
        SYSCALL_NR(nr, regs);
        unsigned long len = ret;
        if (is_open(nr)) { // O_CREAT: para saber quién agota los inodos
            if (nr == NR_openat2) return 0;
            if (nr == NR_open) len = (typeof(len))ARG2(regs);
            else len = (typeof(len))ARG3(regs);
            if (len & 0100) count_write(bpf_get_current_task_btf(), ret, 0, 1);
            return 0;
        }
        long fd = out_fd(nr, regs);
        if (fd < 0) return 0;
        if (nr == NR_fallocate) {
            // Solo KEEP_SIZE (1) reserva sitio; los demás modos lo liberan o lo mueven.
            unsigned long mode = 0;
            mode = (typeof(mode))ARG2(regs);
            if ((u32)mode & ~1u) return 0;
            len = (typeof(len))ARG4(regs);
        }
        if (len) count_write(bpf_get_current_task_btf(), fd, len, 0);
        return 0;
    }
    if (ret < -200) return 0; // -ERESTART* internos
    SYSCALL_NR(nr, regs);
    int err = -ret;
    if ((is_open(nr) || nr == NR_execve) && (err == 2 || err == 13)) failed_open(regs, nr, ret);
    if (!interesting(err, nr)) return 0;

    struct ekey k = { .pid = bpf_get_current_pid_tgid() >> 32, .nr = nr, .err = err };
    u64 now = bpf_ktime_get_ns();
    u32 n = 1;
    struct eval *v = bpf_map_lookup_elem(&ERRS, &k);
    if (v) {
        __sync_fetch_and_add(&v->count, 1);
        if (now - v->last < 1000000000ull) return 0; // como mucho uno por segundo
        v->last = now;
        n = v->count;
    } else {
        struct eval nv = { .last = now, .count = 1 };
        bpf_map_update_elem(&ERRS, &k, &nv, 0);
    }
    struct event *e = ev_new(EV_ERR);
    if (!e) return 0;
    fill_task(e, bpf_get_current_task_btf());
    e->a = err;
    e->b = nr;
    e->n = n;
    if (is_open(nr) || nr == NR_execve) {
        const char *upath = 0;
        if (nr == NR_open || nr == NR_execve) upath = (typeof(upath))ARG1(regs);
        else upath = (typeof(upath))ARG2(regs);
        bpf_probe_read_user_str(e->data, 200, upath);
    }
    long fd = out_fd(nr, regs);
    if (fd >= 0) *(u32 *)e->addr = fd_dev(bpf_get_current_task_btf(), fd); // en qué disco
    if (nr == NR_bind) {
        struct { u16 family, port; } sa = {};
        const void *usa = 0;
        usa = (typeof(usa))ARG2(regs);
        bpf_probe_read_user(&sa, sizeof(sa), usa);
        e->family = sa.family;
        e->dport = sa.port >> 8 | sa.port << 8;
        struct task_struct *t = (void *)bpf_get_current_task();
        struct nsproxy *np = 0;
        struct net *net = 0;
        READ(np, t->nsproxy);
        if (np) READ(net, np->net_ns);
        fill_net(e, net);
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
