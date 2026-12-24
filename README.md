# blackbox

La caja negra de un servidor Linux. Graba lo que pasa en la máquina y, cuando algo se cae, explica por qué y quién lo provocó.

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

![Línea de tiempo en el navegador](docs/web.png)

Todo se queda en la máquina: no envía nada a ningún sitio. Solo observa, nunca corrige. Si no tiene pruebas, dice que no lo sabe.

## Instalar

Hace falta Linux con systemd y root. Se compila con Rust 1.87 o posterior; no necesita clang ni cabeceras del kernel.

```
cargo build --release
sudo target/release/blackbox install
```

Para un binario estático que puedas copiar a cualquier servidor: `rustup target add x86_64-unknown-linux-musl` y `cargo build --release --target x86_64-unknown-linux-musl`.

`sudo blackbox uninstall` lo quita; con `--purge`, también lo grabado.

## Usar

| Orden | Para qué |
|---|---|
| `blackbox why [servicio]` | Por qué falló. Sin nombre, la última avería. `--at 03:12` para otro momento |
| `blackbox incidents --since -24h` | Lista de averías con su causa |
| `blackbox at 03:12` | La máquina tal como estaba: procesos, memoria, discos, puertos |
| `blackbox events -g nginx` | Lo ocurrido, en orden |
| `blackbox web` | Línea de tiempo en el navegador, solo en `127.0.0.1` y con clave |
| `blackbox report informe.html` | Un periodo en un único HTML, para compartirlo |
| `blackbox export carpeta` | Copia de un periodo, para analizarla en otra máquina |

`why`, `incidents`, `at` y `events` aceptan `--json`. El idioma sale del sistema, o de `--lang es|en`.

## Qué reconoce

Disco o inodos llenos, falta de memoria (y si el muerto era inocente), señales y paradas a mano, configuración cambiada, archivos borrados o sin permiso, ejecutables que no existen, puertos ocupados, dependencias caídas, límites de descriptores, caídas del programa, reinicios y cortes de luz. Sigue la cadena hasta el origen: quién escribió la orden, qué cron la lanzó o qué cambio la causó.

## Cuánto acierta

`bench/run.py` provoca averías reales, con distracciones alrededor, y exige acertar la causa **y** el culpable.

| Prueba | Resultado |
|---|---|
| Primer conjunto reservado, primera ejecución | 33 de 42; 3 errores con confianza alta |
| Segundo conjunto reservado, primera ejecución | 56 de 60; en los otros 4 dijo «no lo sé» |
| Los tres conjuntos, versión actual, en GitHub Actions | 152 de 152 (50, 42 y 60), contando como válido «no lo sé» en un escenario |
| Sin eBPF (versión anterior) | 28 de 50; ningún error con confianza alta |

Las dos primeras filas miden averías que las reglas no habían visto; la tercera no, porque los fallos se corrigieron después. Tras el segundo conjunto se arreglaron también errores del grabador. **Los escenarios los escribió quien escribió las reglas**, así que en tu servidor espera menos. La primera vez que el banco corrió en GitHub acertó 22 de 49: allí todo comparte un mismo `.service` y el motor mezclaba programas que no tenían relación, como haría con los trabajos de cron. Ya está corregido, y la CI repite los tres conjuntos en cada cambio. Las primeras ejecuciones están en `bench/reserva-1.json` y `bench/reserva2-1.json`.

Además, la versión anterior a la última revisión se probó en Ubuntu 24.04 (kernel 6.8, x86_64 y ARM64 emulados) con systemd, nginx, redis y cron. En x86_64, también con Docker, reinicios y cortes de corriente. Las sondas actuales se han cargado en x86_64; las de ARM64 compilan, pero no se han vuelto a probar.

## Cuánto cuesta

Medido en una máquina virtual de 4 núcleos:

- 14–17 MB de RAM y alrededor del 0,2 % de un núcleo en reposo.
- Entre 50 y 130 ns más por llamada de escritura.
- Unos 35 MB de disco al día en un servidor simulado con 200 procesos y 5 nuevos por segundo. Tiene tope de tamaño y borra lo más antiguo.
- A 1.700 procesos nuevos por segundo durante 20 minutos: 33 MB de RAM estables, 2,5 % de un núcleo y ninguna ejecución perdida.
- Con ese día entero grabado, `why` tarda 1–2 s, `incidents` 4 s, y usan hasta 530 MB de RAM mientras calculan.

## Límites

- **Secretos.** Tapa contraseñas y claves por el nombre, y no guarda el contenido de archivos privados (`.env`, `*.key`, los que no son legibles por todos). Es una red de seguridad, no una garantía: revisa un informe antes de compartirlo (se crea legible solo para su dueño). `bench/secretos.sh` lo comprueba.
- **Sin eBPF** (kernel sin BTF o contenedor sin permisos) usa el proc connector y `/proc`: ve quién muere, pero no quién envió la señal ni qué llamada falló.
- **Una sola máquina.** Si la causa está en otro servidor, solo verás que no se pudo conectar.
- **Contenedores.** La CI provoca siete averías distintas con Docker y con Podman (`bench/docker.sh`), con root, y comprueba que un `exec` fallido no cuenta como avería. Podman sin root se probó en una versión anterior; Kubernetes, nunca. Cuando un contenedor pierde a otro, solo lo nombra si era el único que atendía ese puerto.
- La lógica interna de un programa no se ve: si falla por un bug propio, enseña su último error con confianza baja.
- Un corte de luz, un reset y un kernel colgado se ven igual.

## Cómo funciona

Sondas eBPF (`bpf/`) avisan de ejecuciones, muertes, señales, sockets y llamadas fallidas; fanotify dice quién tocó cada archivo; se leen también el journal y los logs. Todo va a una base de datos propia (`src/store.rs`): primero un registro con CRC, que sobrevive a un corte, y luego segmentos comprimidos por columnas. Reserva 16 MB para seguir grabando con el disco lleno. El motor (`src/analyze.rs`) puntúa hipótesis según las pruebas y sigue las dependencias hacia atrás.

Si cambias `bpf/blackbox.bpf.c`, regenera los objetos con `bpf/build.sh` (necesita clang).

```
cargo test
sudo python3 bench/run.py            # averías reales; crea y borra cosas en /srv, /etc/bbx-bench y /var/tmp
sudo bench/secretos.sh
```

Licencia: GPL-2.0.
