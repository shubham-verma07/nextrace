#!/bin/sh
# Drop the IPv6 listener on hosts where IPv6 is disabled (nginx would otherwise refuse to start).
if [ ! -s /proc/net/if_inet6 ]; then
  sed -i '/listen \[::\]/d' /etc/nginx/conf.d/default.conf
  echo "nextrace: IPv6 not available, listening on IPv4 only"
fi
