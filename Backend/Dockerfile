# Production image for SafeBrowse Backend API + AIDev ML Runtime.
# Build from the repository root:
#   docker build -f Backend/Dockerfile -t safebrowse-backend:latest .
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    PYTHONPATH=/app/Backend:/app/AIDev

WORKDIR /app

# Install runtime dependencies (Backend + AIDev runtime + gunicorn + Azure SDK)
COPY AIDev/requirements-runtime.txt /app/AIDev/requirements-runtime.txt
COPY Backend/requirements.txt /app/Backend/requirements.txt
RUN pip install --no-cache-dir -r /app/Backend/requirements.txt

# Copy Backend and AIDev application code, lists, and trained .joblib models
COPY Backend/ /app/Backend/
COPY AIDev/aidev/ /app/AIDev/aidev/
COPY AIDev/lists/ /app/AIDev/lists/
COPY AIDev/models/ /app/AIDev/models/

# Non-root runtime user
RUN useradd --create-home --shell /usr/sbin/nologin appuser && \
    chown -R appuser:appuser /app

USER appuser
WORKDIR /app/Backend

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\", \"8000\")}/health', timeout=4)"

# Single worker with threads keeps the ~530MB ML models loaded once in RAM while serving concurrent requests
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT:-8000} --workers ${GUNICORN_WORKERS:-1} --threads ${GUNICORN_THREADS:-4} --timeout ${GUNICORN_TIMEOUT:-120} --forwarded-allow-ips='*' --access-logfile - --error-logfile - app:app"]
