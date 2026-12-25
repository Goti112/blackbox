# blackbox

**La caja negra de un servidor Linux.** Graba lo que pasa en la máquina y, cuando algo se cae, explica por qué y quién lo provocó.

```
$ sudo blackbox why pedidos

2026-12-24 01:08:17  pedidos.py termina con código 1 (llevaba 35 s)
           01:08:17  pedidos.py no puede escribir: el kernel devuelve ENOSPC en write
           01:08:17  /datos se queda sin espacio
           01:08:02  copia-nocturna.sh escribe 48.3 MB (94 % de lo escrito en ese disco)
           01:08:01  «/bin/bash /opt/copia-nocturna.sh» lanzado por cron (usuario root)
           01:07:43  /etc/cron.d/copia creado por ana
                         +* * * * * root /opt/copia-nocturna.sh

Causa probable: disco lleno en /datos: lo llenó copia-nocturna.sh
(confianza alta)
```

![Línea de tiempo en el navegador, con las averías, las gráficas de recursos y la explicación de una de ellas](docs/web.png)

[![CI](https://github.com/Goti112/blackbox/actions/workflows/ci.yml/badge.svg)](https://github.com/Goti112/blackbox/actions/workflows/ci.yml) · [English](README.md)

Todo se queda en la máquina: no envía nada a ningún sitio. Solo observa, nunca corrige. Si no tiene pruebas, dice que no lo sabe.

*Los diagnósticos y la web están en español o inglés, según el idioma del sistema o `--lang es|en`. La ayuda (`--help`) y los comentarios del código, solo en español.*

## Qué se puede hacer

| Orden | Para qué |
| --- | --- |
| `blackbox why [servicio]` | Por qué falló. Sin nombre, la última avería. `--at 03:12` para otro momento |
| `blackbox incidents --since -24h` | Lista de averías con su causa |
| `blackbox at 03:12` | La máquina tal como estaba: procesos, memoria, discos, puertos |
| `blackbox events -g nginx` | Lo ocurrido, en orden |
| `blackbox web` | Línea de tiempo en el navegador, solo en `127.0.0.1` y con clave |
| `blackbox report informe.html` | Un periodo en un único HTML, para compartirlo |
| `blackbox export carpeta` | Copia de un periodo, para analizarla en otra máquina |

`why`, `incidents`, `at` y `events` aceptan `--json`.

**Qué reconoce:** disco o inodos llenos, falta de memoria (y si el muerto era inocente), señales y paradas a mano, configuración cambiada, archivos borrados o sin permiso, ejecutables que no existen, puertos ocupados, dependencias caídas, límites de descriptores, caídas del programa, reinicios y cortes de luz. Sigue la cadena hasta el origen: quién escribió la orden, qué cron la lanzó o qué cambio la causó.

## Cómo funciona

```mermaid
flowchart LR
    Kernel -->|eBPF: ejecuciones, muertes, señales,<br/>sockets, llamadas fallidas| Grabador
    Archivos[Cambios en archivos] -->|fanotify| Grabador
    Logs[Journal y logs] --> Grabador
    Proc["/proc"] -->|muestras periódicas| Grabador
    Grabador -->|secretos tapados| Almacen[(WAL + segmentos comprimidos)]
    Almacen --> Motor[Motor causal]
    Motor --> CLI
    Motor --> Web[Web e informe HTML]
```

| Pieza | Qué hace | Dónde |
| --- | --- | --- |
| Sondas | Avisan de lo que pasa en el kernel | [`bpf/`](bpf/blackbox.bpf.c) |
| Grabador | Junta todas las fuentes | [`src/recorder.rs`](src/recorder.rs) |
| Redacción | Tapa los secretos antes de guardarlos | [`src/redact.rs`](src/redact.rs) |
| Almacén | Base de datos temporal propia | [`src/store.rs`](src/store.rs) |
| Motor | Puntúa hipótesis y sigue las dependencias hacia atrás | [`src/analyze.rs`](src/analyze.rs) |

## Decisiones técnicas

- **Pruebas, no coincidencias.** Una causa puntúa por lo que vio el kernel (devolvió `ENOSPC` a este mismo proceso), no porque dos cosas pasaran cerca en el tiempo. Ver [`src/analyze.rs`](src/analyze.rs).
- **Sobrevive a un corte de luz.** Los datos van primero a un registro con un CRC por trama. Al cerrar un segmento se escribe un archivo temporal, se sincroniza, se renombra y solo entonces se borra el registro: un corte en cualquier punto deja siempre uno de los dos. Ver [`src/store.rs`](src/store.rs).
- **Sigue grabando con el disco lleno.** Reserva 16 MB y los suelta cuando falta sitio, que es justo cuando más importa la grabación.
- **Compartir unidad de systemd no convierte dos procesos en el mismo programa.** Todos los trabajos de cron viven en `cron.service`. El motor solo relaciona procesos del mismo árbol.
- **Funciona sin eBPF.** Si no se pueden cargar las sondas, usa el [proc connector](src/procconn.rs) y `/proc`, con menos detalle.

## Cuánto acierta

`bench/run.py` provoca averías reales, con distracciones alrededor, y exige acertar la causa **y** el culpable.

| Prueba | Resultado |
| --- | --- |
| Primer conjunto reservado, primera ejecución | 33 de 42; 3 errores con confianza alta |
| Segundo conjunto reservado, primera ejecución | 56 de 60; en los otros 4 dijo «no lo sé» |
| Los tres conjuntos, en GitHub Actions | 152 de 152 (50, 42 y 60), contando como válido «no lo sé» en un escenario |
| Sin eBPF (versión anterior) | 28 de 50; ningún error con confianza alta |

Las dos primeras filas miden averías que las reglas no habían visto. La tercera no, porque los fallos se corrigieron después. **Los escenarios los escribió quien escribió las reglas**, así que en tu servidor espera menos.

La primera vez que el banco corrió en GitHub acertó 22 de 49: allí todo comparte un mismo `.service` y el motor mezclaba programas sin relación. Ya está corregido, y la CI repite los tres conjuntos en cada cambio. Las primeras ejecuciones están en [`bench/reserva-1.json`](bench/reserva-1.json) y [`bench/reserva2-1.json`](bench/reserva2-1.json).

La CI también provoca averías en contenedores de verdad con Docker y Podman ([`bench/docker.sh`](bench/docker.sh)), y siembra secretos falsos para comprobar que ninguno acaba en la grabación ([`bench/secretos.sh`](bench/secretos.sh)).

```sh
cargo test                       # 43 pruebas, sin root
sudo python3 bench/run.py        # averías reales; crea y borra cosas en /srv, /etc/bbx-bench y /var/tmp
sudo bench/secretos.sh
```

⚠️ `bench/docker.sh` borra **todos** los contenedores de la máquina: ejecútalo solo en una de usar y tirar.

## Cuánto cuesta

Medido en una máquina virtual de 4 núcleos **con una versión anterior**; no se ha repetido desde entonces:

- 14–17 MB de RAM y alrededor del 0,2 % de un núcleo en reposo.
- Entre 50 y 130 ns más por llamada de escritura.
- Unos 35 MB de disco al día en un servidor simulado con 200 procesos y 5 nuevos por segundo. Tiene tope de tamaño y borra lo más antiguo.
- A 1.700 procesos nuevos por segundo durante 20 minutos: 33 MB de RAM estables, 2,5 % de un núcleo y ninguna ejecución perdida.
- Con ese día entero grabado, `why` tarda 1–2 s, `incidents` 4 s, y usan hasta 530 MB de RAM mientras calculan.

## Cómo ejecutarlo

Hace falta Linux con systemd, root y Rust 1.87 o posterior. No necesita clang ni cabeceras del kernel.

```sh
git clone https://github.com/Goti112/blackbox.git && cd blackbox
cargo build --release
sudo target/release/blackbox install
```

`sudo blackbox uninstall` lo quita; con `--purge`, también lo grabado.

Para un binario estático que puedas copiar a cualquier servidor: `rustup target add x86_64-unknown-linux-musl` y `cargo build --release --target x86_64-unknown-linux-musl`.

Si cambias `bpf/blackbox.bpf.c`, regenera los objetos con `bpf/build.sh` (este sí necesita clang).

## Límites conocidos

- **Secretos.** Tapa contraseñas y claves por el nombre, y no guarda el contenido de archivos privados (`.env`, `*.key`, los que no son legibles por todos). Es una red de seguridad, no una garantía: revisa un informe antes de compartirlo.
- **Sin eBPF** (kernel sin BTF o contenedor sin permisos) ve quién muere, pero no quién envió la señal ni qué llamada falló.
- **Una sola máquina.** Si la causa está en otro servidor, solo verás que no se pudo conectar.
- **ARM64.** Una versión anterior se probó en ARM64 emulado. Las sondas actuales compilan, pero no se han cargado ahí.
- **Contenedores.** Probado con Docker y Podman con root. Podman sin root se probó en una versión anterior; Kubernetes, nunca. Cuando un contenedor pierde a otro, solo lo nombra si era el único que atendía ese puerto.
- La lógica interna de un programa no se ve: si falla por un bug propio, enseña su último error con confianza baja.
- Un corte de luz, un reset y un kernel colgado se ven igual.

## Licencia

[GPL-2.0](LICENSE)
