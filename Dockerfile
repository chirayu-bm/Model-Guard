# =============================================================================
# Model Guard — Production Dockerfile
# =============================================================================
# Multi-step optimized build for an AI security middleware with ML models.
#
# Build:  docker build -t model-guard:latest .
# Run:    docker run -p 5000:5000 -v mg-data:/app/data model-guard:latest
# =============================================================================

FROM python:3.11-slim AS base

# ---------------------------------------------------------------------------
# System dependencies & security hardening
# ---------------------------------------------------------------------------
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        curl \
        && \
    rm -rf /var/lib/apt/lists/* && \
    # Create non-root application user
    groupadd --gid 1000 appuser && \
    useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash appuser

# ---------------------------------------------------------------------------
# Working directory
# ---------------------------------------------------------------------------
WORKDIR /app

# ---------------------------------------------------------------------------
# Python dependencies (cached layer — changes less often than app code)
# ---------------------------------------------------------------------------
COPY requirements.txt .

# Install CPU-only PyTorch first (saves ~1.5GB vs CUDA version),
# then install remaining dependencies.
RUN pip install --no-cache-dir \
        torch --extra-index-url https://download.pytorch.org/whl/cpu && \
    pip install --no-cache-dir -r requirements.txt

# ---------------------------------------------------------------------------
# Application code
# ---------------------------------------------------------------------------
COPY . .

# ---------------------------------------------------------------------------
# Pre-download HuggingFace ML models during build
# ---------------------------------------------------------------------------
# This makes the image larger (~3.5GB) but ensures:
#   - Container starts without internet access
#   - Startup time is predictable (~5s vs ~5min on first run)
#   - /ready probe passes immediately after process starts
ENV HF_HOME=/app/.cache/huggingface
RUN python -c "\
from transformers import pipeline; \
print('Downloading deberta-v3-base-prompt-injection-v2...'); \
pipeline('text-classification', model='ProtectAI/deberta-v3-base-prompt-injection-v2', truncation=True, max_length=512); \
print('Downloading jailbreak-classifier...'); \
pipeline('text-classification', model='jackhhao/jailbreak-classifier', truncation=True, max_length=512); \
print('All models downloaded successfully.'); \
"

# ---------------------------------------------------------------------------
# Create data directory for SQLite (mount point for volumes)
# ---------------------------------------------------------------------------
RUN mkdir -p /app/data /app/reports && \
    chown -R appuser:appuser /app

# ---------------------------------------------------------------------------
# Environment variables (defaults for production)
# ---------------------------------------------------------------------------
ENV APP_ENV=production \
    FLASK_DEBUG=false \
    FLASK_HOST=0.0.0.0 \
    FLASK_PORT=5000 \
    LOG_LEVEL=INFO \
    LOG_FORMAT=json \
    DATABASE_PATH=/app/data/model_guard.db \
    TARGET_MODEL_TYPE=spam_classifier \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# ---------------------------------------------------------------------------
# Switch to non-root user
# ---------------------------------------------------------------------------
USER appuser

# ---------------------------------------------------------------------------
# Expose application port
# ---------------------------------------------------------------------------
EXPOSE 5000

# ---------------------------------------------------------------------------
# Health check (uses the /health endpoint from Phase 1)
# ---------------------------------------------------------------------------
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:5000/health || exit 1

# ---------------------------------------------------------------------------
# Start with gunicorn (production WSGI server)
# ---------------------------------------------------------------------------
CMD ["gunicorn", "--config", "gunicorn.conf.py", "app:app"]
