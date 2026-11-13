# Multi-stage Docker build for BountyPilot
FROM node:20-alpine AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Python runtime stage
FROM python:3.12-slim
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy python project definitions
COPY pyproject.toml README.md ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir . uvicorn

# Copy backend source code
COPY src/ ./src/

# Copy built frontend assets from builder stage
COPY --from=frontend-builder /build/frontend/dist ./frontend/dist

# Environment variables
ENV PYTHONUNBUFFERED=1
ENV BOUNTYPILOT_ENV=production
ENV BOUNTYPILOT_DB=/app/data/bountypilot.db
ENV PYTHONPATH=/app/src

# Create storage volume directory and non-root application user
RUN mkdir -p /app/data && \
    groupadd -g 10001 bountypilot && \
    useradd -u 10001 -g bountypilot -s /bin/sh -m bountypilot && \
    chown -R bountypilot:bountypilot /app

USER 10001:10001

EXPOSE 8000

# Health check
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:8000/api/health || exit 1

CMD ["uvicorn", "bountypilot.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
