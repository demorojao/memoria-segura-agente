FROM python:3.12-slim
WORKDIR /app
COPY src/ src/
ENV PYTHONPATH=/app/src MEMORIA_SEGURA_HOST=0.0.0.0 MEMORIA_SEGURA_DB=/data/memoria_segura.db
RUN mkdir -p /data && useradd -r app && chown app /data
USER app
VOLUME /data
EXPOSE 8765
HEALTHCHECK CMD python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8765/health')"
CMD ["python3", "-m", "memoria_segura"]
