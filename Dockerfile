# Прод-стадия: API (используется сервисами db-init и api)
FROM python:3.12-slim AS base
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

# Dev-стадия: быстрые автотесты без БД. Полный прогон на временном
# PostgreSQL: python scripts/test_postgres.py (см. docs/DEPLOYMENT.md).
FROM base AS dev
COPY pytest.ini ./
COPY tests ./tests
RUN pip install --no-cache-dir pytest
CMD ["pytest"]
