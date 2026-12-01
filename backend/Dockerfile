# Multi-stage build.
#   default target (runtime) : API, migrations, housekeeping worker, tests
#   target "scanner"         : runtime + bundled scanning engines (no manual installation needed)

# ---------------------------------------------------------------- application
FROM python:3.12.16-slim-bookworm AS app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --system emprit && useradd --system --gid emprit --home-dir /app --shell /usr/sbin/nologin emprit
# PDF reports (WeasyPrint): Pango/HarfBuzz text layout and the report fonts (Inter, DejaVu Sans Mono).
RUN apt-get update && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0       fonts-inter fonts-dejavu-core && rm -rf /var/lib/apt/lists/* && fc-cache -f
ENV XDG_CACHE_HOME=/tmp/.cache

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY --chown=root:root . .

USER emprit
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=2).status == 200 else 1)"

# Scale API processes with the host: EMPRIT_API_WORKERS (default 2; roughly one per CPU core).
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers ${EMPRIT_API_WORKERS:-2} --no-server-header"]

# ---------------------------------------------------------------- engines (download + verify)
# Versions and SHA-256 values are pinned from the official ProjectDiscovery release checksum files.
# A mismatch fails the build. All four engines are MIT licensed (see docs/third-party.md).
FROM debian:bookworm-slim AS engines
ARG TARGETARCH=amd64
ARG SUBFINDER_VERSION=2.17.0
ARG SUBFINDER_SHA256_amd64=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37
ARG SUBFINDER_SHA256_arm64=24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190
ARG DNSX_VERSION=1.3.1
ARG DNSX_SHA256_amd64=438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533
ARG DNSX_SHA256_arm64=dd657dd1ccee5e137eca2dbad0e97dbd067555f744adb97efcda774f1b2fbde1
ARG HTTPX_VERSION=1.12.0
ARG HTTPX_SHA256_amd64=9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76
ARG HTTPX_SHA256_arm64=fd7b123c1dfbc3d69f19f524e4eebcd6ec06b9a6cbd56813c76f11645197331e
ARG NAABU_VERSION=2.7.0
ARG NAABU_SHA256_amd64=0cc77c0ca32d2f519ffbaa7665bb0e7c88c40753ab22f03551d453a1a823e9f0
ARG NAABU_SHA256_arm64=e88af9bbfd777e2ffab6f84696747ba74de98fafeda882c078d158a610dbd86e
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256_amd64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_arm64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
# nuclei-templates has no published checksum file; this SHA-256 was computed from the tagged archive
# and pinned. Only the http/ categories used by EMPRIT are kept in the image.
ARG NUCLEI_TEMPLATES_VERSION=10.5.3
ARG NUCLEI_TEMPLATES_SHA256=6a4b0670b52c5186391ed41bbe26de5f14a682aa7dc37aa9bec6e896accf2be5
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip && rm -rf /var/lib/apt/lists/*
RUN set -eu; mkdir -p /out; cd /tmp;     case "$TARGETARCH" in amd64|arm64) ;; *) echo "unsupported architecture $TARGETARCH" >&2; exit 1;; esac;     fetch() {       name="$1"; ver="$2"; sum="$3"; zip="${name}_${ver}_linux_${TARGETARCH}.zip";       curl -fsSL -o "$zip" "https://github.com/projectdiscovery/${name}/releases/download/v${ver}/${zip}";       echo "${sum}  ${zip}" | sha256sum -c -;       unzip -o -q "$zip" "$name" -d /out; chmod 0755 "/out/$name";     };     if [ "$TARGETARCH" = arm64 ]; then       fetch subfinder "$SUBFINDER_VERSION" "$SUBFINDER_SHA256_arm64"; fetch dnsx "$DNSX_VERSION" "$DNSX_SHA256_arm64";       fetch httpx "$HTTPX_VERSION" "$HTTPX_SHA256_arm64"; fetch naabu "$NAABU_VERSION" "$NAABU_SHA256_arm64"; fetch nuclei "$NUCLEI_VERSION" "$NUCLEI_SHA256_arm64";     else       fetch subfinder "$SUBFINDER_VERSION" "$SUBFINDER_SHA256_amd64"; fetch dnsx "$DNSX_VERSION" "$DNSX_SHA256_amd64";       fetch httpx "$HTTPX_VERSION" "$HTTPX_SHA256_amd64"; fetch naabu "$NAABU_VERSION" "$NAABU_SHA256_amd64"; fetch nuclei "$NUCLEI_VERSION" "$NUCLEI_SHA256_amd64";     fi

RUN set -eu; cd /tmp;     curl -fsSL -o nt.tar.gz "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.tar.gz";     echo "${NUCLEI_TEMPLATES_SHA256}  nt.tar.gz" | sha256sum -c -;     mkdir -p /templates; tar -xzf nt.tar.gz -C /tmp;     for d in cves vulnerabilities exposures misconfiguration takeovers; do       mkdir -p "/templates/http/$d"; cp -r "/tmp/nuclei-templates-${NUCLEI_TEMPLATES_VERSION}/http/$d/." "/templates/http/$d/"; done;     echo "${NUCLEI_TEMPLATES_VERSION}" > /templates/VERSION

# ---------------------------------------------------------------- scanner worker
FROM app AS scanner
USER root
# Nmap is installed from the Debian archive at build time (Nmap Public Source License; not redistributed
# in this repository). It runs unprivileged (TCP connect, -sV only); the container keeps all capabilities dropped.
ARG NMAP_VERSION=7.93*
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8 ca-certificates "nmap=${NMAP_VERSION}" "nmap-common=${NMAP_VERSION}" \
    && rm -rf /var/lib/apt/lists/*
COPY --from=engines /out/ /usr/local/bin/
COPY --from=engines /templates/ /opt/nuclei-templates/
# Managed engine versions (Engine Manager) live on the "engines" volume; the image binaries stay as fallback.
RUN mkdir -p /opt/emprit/engines && chown emprit:emprit /opt/emprit/engines
# Engines write config/cache under $HOME; keep it on a writable tmpfs.
ENV HOME=/tmp/emprit-home
USER emprit
HEALTHCHECK NONE
CMD ["python", "-m", "app.scanning.runner"]

# ---------------------------------------------------------------- default target
FROM app AS runtime
