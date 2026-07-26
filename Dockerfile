FROM python:3.12-slim

LABEL maintainer="Sifuna Codex"
LABEL description="Sentinel IDS - Network Intrusion Detection Dashboard"

RUN apt-get update && apt-get install -y --no-install-recommends \
    snort \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /var/log/snort logs instance data

EXPOSE 5000

ENV FLASK_APP=run.py
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/health')" || exit 1

CMD ["python", "run.py"]
