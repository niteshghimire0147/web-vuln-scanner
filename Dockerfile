# web-vuln-scanner — container image
#
# Build:  docker build -t web-vuln-scanner .
# Run:    docker run --rm -v "$PWD/output:/app/output" web-vuln-scanner \
#             --url http://host.docker.internal:8080 --json
#
# Reports are written to /app/output; mount a volume there to keep them.
# Authorized testing only — scan systems you own or have written permission to test.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dependencies first for better layer caching
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY main.py config.yaml ./
COPY core/ core/
COPY modules/ modules/
COPY reporter/ reporter/
COPY utils/ utils/
COPY ingest/ ingest/
COPY automation/ automation/
COPY agentic/ agentic/
COPY compliance/ compliance/
COPY data/ data/

# Run as an unprivileged user
RUN useradd --create-home --uid 10001 scanner \
    && mkdir -p /app/output \
    && chown -R scanner:scanner /app/output
USER scanner

VOLUME ["/app/output"]

ENTRYPOINT ["python", "main.py"]
CMD ["--help"]
