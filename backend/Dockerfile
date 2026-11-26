FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    curl \
    openssh-client \
 && rm -rf /var/lib/apt/lists/*

COPY src/discovery-core /opt/discovery-core
RUN pip install --no-cache-dir /opt/discovery-core

COPY backend/pyproject.toml ./
RUN pip install --no-cache-dir -e .

COPY backend .

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
