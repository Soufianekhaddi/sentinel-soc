FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY ai-soc-backend/requirements.txt /tmp/requirements.txt
RUN python -m pip install --no-cache-dir -r /tmp/requirements.txt

COPY ai-soc-backend /app/ai-soc-backend
COPY frontend /app/frontend

EXPOSE 8000

CMD ["python", "-m", "uvicorn", "main:app", "--app-dir", "/app/ai-soc-backend", "--host", "0.0.0.0", "--port", "8000"]
