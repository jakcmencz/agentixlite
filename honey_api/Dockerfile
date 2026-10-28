FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY honey_api/requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt
COPY agentix /app/agentix
COPY honey_api/app.py /app/app.py
RUN groupadd --system --gid 10001 agentix-honey \
    && useradd --system --uid 10001 --gid 10001 --home-dir /nonexistent --no-create-home agentix-honey
USER 10001:10001
CMD ["uvicorn","app:app","--host","0.0.0.0","--port","8080","--no-access-log","--timeout-keep-alive","5","--limit-concurrency","100","--limit-max-requests","10000"]
