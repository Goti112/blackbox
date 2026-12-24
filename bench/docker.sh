#!/bin/bash
# Averías con contenedores de verdad. Para una VM de usar y tirar: borra TODOS los
# contenedores. Necesita docker, busybox-static y blackbox ya instalado.
C="${C:-sudo docker}" # o C="sudo podman", o C=podman sin root
W="sudo blackbox --lang es why"
mkdir -p /tmp/img/bin /tmp/img/tmp /tmp/img/etc; cp /bin/busybox /tmp/img/bin/; for c in sh sleep cat nc tail dd grep echo; do ln -sf busybox /tmp/img/bin/$c; done
$C rm -f $($C ps -aq) >/dev/null 2>&1; sudo umount /datosd; sudo rm -f /imgd
sudo tar c -C /tmp/img . | $C import - mini >/dev/null; D="$C run -d"
echo "=== 1 docker stop"; $D --name web mini sleep 900 >/dev/null; sleep 5; $C stop -t 2 web >/dev/null; sleep 4; $W web
echo "=== 2 limite de memoria"; $D --name informes --memory 60m --memory-swap 60m mini sh -c 'sleep 4; tail /dev/zero' >/dev/null; sleep 14; $W informes
echo "=== 3 config montada"; sudo mkdir -p /srv/api; echo modo=normal | sudo tee /srv/api/api.conf >/dev/null
$D --name api -v /srv/api/api.conf:/etc/api.conf mini sh -c 'grep -q modo=normal /etc/api.conf || { echo "api.conf: modo desconocido"; exit 1; }; sleep 900' >/dev/null; sleep 5
echo modo=raro | sudo tee /srv/api/api.conf >/dev/null; sleep 1; $C restart -t 1 api >/dev/null; sleep 5; $W api
echo "=== 4 dependencia"; $C network create red >/dev/null 2>&1; $D --network red --name bd mini sh -c 'while true; do nc -l -p 5432 </dev/null >/dev/null; done' >/dev/null; sleep 2
IP=$($C inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' bd)
$D --network red --name tienda mini sh -c "n=0; while true; do if nc -w 2 $IP 5432 </dev/null; then n=0; else n=\$((n+1)); [ \$n -ge 3 ] && { echo 'sin base de datos'; exit 1; }; fi; sleep 1; done" >/dev/null; sleep 7; $C kill bd >/dev/null; sleep 16; $W tienda
echo "=== 5 disco"; sudo truncate -s 40M /imgd; sudo mkfs.ext4 -q -F /imgd; sudo mkdir -p /datosd; sudo mount -o loop /imgd /datosd; sudo chmod 777 /datosd
$D --name cola -v /datosd:/d mini sh -c 'while echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >> /d/cola; do sleep 0.05; done; exit 1' >/dev/null; sleep 4
$D --name volcado -v /datosd:/d mini sh -c 'dd if=/dev/zero of=/d/volcado bs=1M; sleep 60' >/dev/null; sleep 40; $W cola
echo "=== 6 orden inexistente"; $D --name roto mini /bin/noexiste 2>&1 | tail -1 | cut -c1-150; sleep 4; $W roto
echo "=== incidentes"; sudo blackbox --lang es incidents --since -5m
