FROM python:3.11-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8080
RUN pip install --no-cache-dir flask==3.1.2 waitress==3.0.2
COPY server.py index.html ./
COPY fonts/ ./fonts/
COPY vendor/ ./vendor/
RUN mkdir -p /app/data && useradd --uid 10001 --no-create-home appuser && chown -R appuser:appuser /app
USER appuser
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/', timeout=3)"
CMD ["python", "server.py"]
