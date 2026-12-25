#!/bin/sh
# Create a small private CA and a server certificate for NexTrace's HTTPS listener.
#   scripts/make-tls-cert.sh <server-ip-or-name> [more names...]
# Example (production host):  scripts/make-tls-cert.sh 192.168.1.225 nextrace.lan
# Output in deploy/tls/: ca.pem (give this to agents: --ca-file / MSI CA_FILE), ca.key (keep offline),
# fullchain.pem + privkey.pem (mounted into the web container). Re-running keeps an existing CA.
# Prefer a certificate from your organisation's CA when you have one: copy it to fullchain.pem/privkey.pem.
set -eu
[ $# -ge 1 ] || { echo "usage: $0 <server-ip-or-dns-name> [...]" >&2; exit 2; }
cd "$(dirname "$0")/.."
D=deploy/tls
mkdir -p "$D"
umask 077
if [ ! -s "$D/ca.key" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -subj "/CN=NexTrace private CA" -keyout "$D/ca.key" -out "$D/ca.pem" 2>/dev/null
  echo "created CA $D/ca.pem"
fi
SAN=""
for n in "$@"; do
  case "$n" in
    *[!0-9.]*) SAN="${SAN:+$SAN,}DNS:$n" ;;
    *)         SAN="${SAN:+$SAN,}IP:$n" ;;
  esac
done
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
  -keyout "$D/privkey.pem" -out "$D/server.csr" 2>/dev/null
printf "subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\nbasicConstraints=CA:FALSE\n" "$SAN" > "$D/ext.cnf"
openssl x509 -req -in "$D/server.csr" -CA "$D/ca.pem" -CAkey "$D/ca.key" -CAcreateserial -days 825 \
  -extfile "$D/ext.cnf" -out "$D/server.pem" 2>/dev/null
cat "$D/server.pem" "$D/ca.pem" > "$D/fullchain.pem"
rm -f "$D/server.csr" "$D/ext.cnf" "$D/server.pem" "$D/ca.srl"
chmod 644 "$D/fullchain.pem" "$D/ca.pem"
chmod 600 "$D/privkey.pem" "$D/ca.key"
# the nginx worker in the web container reads the key as root at start-up; keep it out of other users' reach
echo "server certificate for: $SAN"
echo "agents: use --ca-file with a copy of $D/ca.pem (never copy ca.key)"
openssl x509 -in "$D/fullchain.pem" -noout -fingerprint -sha256 | sed 's/^/certificate /'
