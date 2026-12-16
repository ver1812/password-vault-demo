FROM node:24.22.3-bookworm-slim@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530 AS frontend
WORKDIR /frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM frontend AS browser
RUN npx playwright install --with-deps --only-shell chromium
CMD ["npx", "playwright", "test"]

FROM python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 VAULT_SPA_ROOT=/app/spa
WORKDIR /app/backend
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ ./
COPY --from=frontend /frontend/dist /app/spa
RUN useradd --uid 10001 --create-home vault
USER vault
EXPOSE 8000
CMD ["sh", "-ec", "python manage.py migrate --noinput && python manage.py cleanup_expired && exec gunicorn config.wsgi:application"]
