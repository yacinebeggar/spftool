FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 8000
# ONE worker on purpose: upload jobs, the import lock and caches live in process memory.
# Sync endpoints run in a thread pool, so concurrent searches are still fine.
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
