FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /workspace

# tshark for packet inspection, libcap2-bin for setcap. Answer the debconf
# prompt so non-root members of the wireshark group may capture.
RUN echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections \
    && apt-get update && apt-get install -y --no-install-recommends \
    tshark \
    libpcap-dev \
    libcap2-bin \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Install CPU-only PyTorch first to keep final Docker image < 1 GB
RUN pip install torch --index-url https://download.pytorch.org/whl/cpu

COPY requirements.txt .
RUN pip install -r requirements.txt \
    && apt-get purge -y gcc && apt-get autoremove -y

# Unprivileged runtime user. Only dumpcap gets raw-capture capabilities,
# not the Python interpreter.
RUN groupadd --system cryptolens \
    && useradd --system --gid cryptolens --home-dir /workspace --shell /usr/sbin/nologin cryptolens \
    && setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap

COPY --chown=cryptolens:cryptolens backend/ ./backend/
COPY --chown=cryptolens:cryptolens captures/ ./captures/

RUN mkdir -p backend/uploads backend/stored_results backend/generated_reports \
    && chown -R cryptolens:cryptolens backend/uploads backend/stored_results backend/generated_reports backend/data

USER cryptolens

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
    CMD python -c "import urllib.request,os;urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\",\"8000\")}/health',timeout=4)" || exit 1

# PaaS hosts (Render, etc.) inject $PORT; bind on all interfaces inside the container only.
CMD ["sh", "-c", "exec uvicorn backend.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips=${FORWARDED_ALLOW_IPS:-127.0.0.1}"]
