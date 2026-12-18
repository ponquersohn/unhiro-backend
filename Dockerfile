FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml LICENSE NOTICE ./
COPY app/ app/
RUN pip install --no-cache-dir . && \
    useradd --system --uid 10001 --home-dir /app unhiro

USER 10001
EXPOSE 8000
CMD ["unhiro-api"]
