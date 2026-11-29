# cloudily.xyz backend (build from the repository root: docker build -f backend/Dockerfile .)
FROM python:3.12-slim

WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

COPY backend/ backend/
COPY packaging/install.sh packaging/install.sh
COPY packaging/release-pubkey.hex packaging/release-pubkey.hex
COPY cloudboot/__init__.py cloudboot/chain.py cloudboot/

RUN useradd -r -u 10001 cloudily && mkdir -p /data/artifacts && chown -R cloudily /data   # a new named volume mounted at /data inherits this owner
USER cloudily
ENV STORAGE_DIR=/data/artifacts CLOUDILY_ENV=production
VOLUME /data

EXPOSE 9000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:9000/health', timeout=4)"
CMD ["uvicorn", "backend.app:app", "--host", "0.0.0.0", "--port", "9000", "--proxy-headers"]
