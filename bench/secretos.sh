#!/bin/bash
# Escribe secretos canario por todas partes y comprueba que ninguno queda en la
# grabación. Necesita root. Uso: bench/secretos.sh [binario]
B=$(realpath "${1:-target/release/blackbox}"); D=$(mktemp -d); E=/etc/bbx-secretos
trap 'kill $R 2>/dev/null; rm -rf "$D" $E' EXIT
mkdir -p $E; for f in a.conf llave .env; do echo inicio > $E/$f; done; chmod 600 $E/llave
"$B" --dir "$D/r" record -q & R=$!; sleep 3
cat > $E/a.conf <<'EOF'
testigo = VISIBLE
db_password = CANARIO01
url=postgres://u:CANARIO02@h/db
aws_secret_access_key=CANARIO03
token: "CANARIO04"
Authorization: Bearer CANARIO05
requirepass CANARIO06
{"apiKey":"CANARIO07","n":1}
  password:
    CANARIO08
psk=CANARIO09
pass = CANARIO24
DBPASS=CANARIO25
mirror=https://CANARIO26@github.com/o/r
-----BEGIN RSA PRIVATE KEY-----
CANARIO23
-----END RSA PRIVATE KEY-----
EOF
echo CANARIO10 > $E/llave; echo CANARIO11 > $E/server.key; echo 'X=CANARIO12' > $E/.env
echo 'u:CANARIO14:1' > $E/shadow; echo 'u:CANARIO15' > $E/.htpasswd
cp /bin/true "$D/mysql"; cp /bin/true "$D/curl"
/bin/true --password CANARIO16; "$D/mysql" -pCANARIO17; /bin/true --password=CANARIO18
"$D/curl" -u root:CANARIO19; /bin/true -H "Authorization: Bearer CANARIO20"
MYSQL_PWD=CANARIO21 /bin/true; bash -c 'PGPASSWORD=CANARIO22 /bin/true; /bin/true x'
/bin/true pass=CANARIO27; /bin/true clone https://CANARIO28@github.com/o/r
"$D/curl" -d '{"password":"CANARIO30"}' -H X-Api-Key:CANARIO31 'https://h/?user=1&token=CANARIO32'
/bin/true postgres://u:12/CANARIO33@db/x
# La sonda corta la orden a 255 bytes: justo dentro de la clave.
/bin/true "$(printf 'x%.0s' {1..205})" --db postgres://u:12/CANARIO34CANARIO34CANARIO34@db/x
/bin/true "$(printf 'x%.0s' {1..212})" --db postgres://u:CANARIO29CANARIO29CANARIO29@db/x
sleep 4; kill $R; wait $R
O=$("$B" --dir "$D/r" events --all --since -5m --json)
grep -q VISIBLE <<<"$O" || { echo "la prueba no grabó nada"; exit 2; }
L=$(grep -o 'CANARIO[0-9]*' <<<"$O" | sort -u); [ -z "$L" ] && echo "ningún secreto en la grabación" || { echo "FILTRADOS:" $L; exit 1; }
