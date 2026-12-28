FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SANDBOX_DIR=/app/sandbox \
    PS_TIMEOUT_SECONDS=15

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py agent.py ./
COPY tools ./tools
COPY templates ./templates

RUN mkdir -p /app/sandbox

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
