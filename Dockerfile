# --- build the dashboard
FROM node:22-slim AS web
WORKDIR /web
COPY frontend/package.json ./
RUN npm install
COPY frontend/ ./
RUN npm run build

# --- API
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ backend/
COPY sample_data/ sample_data/
COPY --from=web /web/dist frontend/dist
ENV PYTHONPATH=/app/backend WARDEN_DB=/data/warden.db
RUN useradd -r -u 10001 warden && mkdir -p /data && chown warden /data
USER warden
EXPOSE 8000
CMD ["uvicorn", "warden.api:app", "--host", "0.0.0.0", "--port", "8000"]
