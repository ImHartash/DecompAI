FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY decompai ./decompai
RUN pip install --no-cache-dir ".[server]" && mkdir /data && chown 10001:10001 /data
ENV DECOMPAI_BIND=0.0.0.0 DECOMPAI_DATA=/data PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
CMD ["python", "-m", "decompai.server"]
