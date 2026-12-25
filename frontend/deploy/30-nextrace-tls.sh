#!/bin/sh
# Optional HTTPS listener (for the web UI and for endpoint agents, which refuse plain HTTP).
# Enabled when a certificate and key are mounted at /etc/nextrace/tls/{fullchain.pem,privkey.pem}
# (see scripts/make-tls-cert.sh). Nothing changes when they are absent.
set -eu
TLS=/etc/nextrace/tls
PORT="${NEXTRACE_HTTPS_PORT:-8443}"
CONF=/etc/nginx/conf.d/default.conf
if [ -s "$TLS/fullchain.pem" ] && [ -s "$TLS/privkey.pem" ]; then
  # Reuse the plain-HTTP server block, switching the listener to TLS on $PORT.
  awk -v port="$PORT" -v tls="$TLS" '
    /^server \{/ { inblock=1 }
    inblock && /listen \[::\]/ { if (ENVIRON["NEXTRACE_IPV6"] != "0") print "    listen [::]:" port " ssl;"; next }
    inblock && /listen / { print "    listen " port " ssl;"; print "    http2 on;";
      print "    ssl_certificate " tls "/fullchain.pem;"; print "    ssl_certificate_key " tls "/privkey.pem;";
      print "    ssl_protocols TLSv1.2 TLSv1.3;"; print "    ssl_prefer_server_ciphers off;";
      print "    ssl_session_cache shared:nextrace:4m;"; print "    ssl_session_timeout 1d;";
      next }
    inblock { print }
    /^\}/ { inblock=0 }
  ' "$CONF" > /etc/nginx/conf.d/nextrace-tls.conf
  # HSTS for the TLS server only; it must sit in the shared snippet because locations override add_header
  { cat /etc/nginx/snippets/security-headers.conf; echo 'add_header Strict-Transport-Security "max-age=31536000" always;'; } \
    > /etc/nginx/snippets/security-headers-tls.conf
  sed -i 's|snippets/security-headers.conf|snippets/security-headers-tls.conf|' /etc/nginx/conf.d/nextrace-tls.conf
  [ -s /proc/net/if_inet6 ] || sed -i '/listen \[::\]/d' /etc/nginx/conf.d/nextrace-tls.conf
  echo "nextrace: HTTPS enabled on port $PORT"
else
  echo "nextrace: no certificate in $TLS, HTTPS listener disabled (agents need HTTPS; see docs/ENDPOINT_AGENT.md)"
fi
