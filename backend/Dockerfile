# NexTrace API and worker image (same image, different command)
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    NEXTRACE_DATA_DIR=/data

# Network tools are invoked only through the allow-listed, argv-only runner in app/services/proc.py.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      iputils-ping iputils-tracepath traceroute iproute2 nmap ethtool mtr-tiny iw libcap2-bin ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .

# Unprivileged runtime user. The interpreter, ping, mtr-packet and nmap get CAP_NET_RAW as a *file*
# capability so ARP, ICMP, MTR and (only when an admin enables it) nmap OS detection work without
# root. Only NET_RAW is set: it is the one capability the container is granted (cap_add) and a file
# capability outside the bounding set would make the binary fail to start. Port scans themselves are
# always TCP connect scans (-sT) and need no capability. iw is only used read-only (iw dev <if> link).
RUN groupadd --system --gid 10001 nextrace \
 && useradd --system --uid 10001 --gid nextrace --home-dir /app --shell /usr/sbin/nologin nextrace \
 && mkdir -p /data && chown nextrace:nextrace /data \
 && setcap cap_net_raw+ep "$(readlink -f /usr/local/bin/python3)" \
 && setcap cap_net_raw+ep /usr/bin/ping \
 && setcap cap_net_raw+ep /usr/bin/mtr-packet \
 && setcap cap_net_raw+ep /usr/bin/nmap \
 && apt-get purge -y libcap2-bin && apt-get autoremove -y

USER nextrace
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:' + __import__('os').getenv('NEXTRACE_API_PORT','8000') + '/api/health', timeout=4).status == 200 else 1)"

CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host ${NEXTRACE_API_HOST:-127.0.0.1} --port ${NEXTRACE_API_PORT:-8000} --proxy-headers --forwarded-allow-ips=127.0.0.1"]
