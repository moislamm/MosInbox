FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    MOSINBOX_DATA=/data \
    MOSINBOX_IMPORT=/import \
    MOSINBOX_HOST=0.0.0.0 \
    MOSINBOX_PORT=8080

RUN apt-get update \
 && apt-get install -y --no-install-recommends tesseract-ocr poppler-utils ca-certificates smbclient openssh-client sshpass \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir Pillow==13.0.0 pillow-heif==1.9.0 pypdf==7.3.1 segno==1.6.6 zxing-cpp==3.2.1 \
 && useradd --create-home --uid 10001 mosinbox \
 && mkdir -p /data /import/processed /import/failed \
 && chown -R mosinbox:mosinbox /data /import

WORKDIR /app
COPY app.py /app/app.py
COPY icon.png /app/icon.png
RUN chmod 644 /app/app.py /app/icon.png

USER mosinbox
VOLUME ["/data", "/import"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)"

CMD ["python3", "/app/app.py"]
