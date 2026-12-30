FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY docker-entrypoint.py ./docker-entrypoint.py

RUN groupadd --system scanner \
    && useradd --system --gid scanner --home-dir /app --no-create-home scanner \
    && mkdir -p /app/data/quarantine /app/data/reports \
    && chown -R scanner:scanner /app/app /app/data \
    && chmod 700 /app/data/quarantine /app/data/reports

EXPOSE 8080

ENTRYPOINT ["python", "/app/docker-entrypoint.py"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
