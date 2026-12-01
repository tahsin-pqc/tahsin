FROM python:3.12-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir ".[api]" && useradd -m app && mkdir /data && chown app /data
USER app
ENV TAHSIN_DB=/data/tahsin.db
EXPOSE 8000
CMD ["uvicorn", "tahsin.api:app", "--host", "0.0.0.0", "--port", "8000"]
