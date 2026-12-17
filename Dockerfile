# Shinonome EDI vulnerable lab: web (5000) only. 0.0.0.0 inside the container; compose publishes it on 127.0.0.1 only
FROM python:3.11-slim
RUN pip install --no-cache-dir flask==3.0.3 \
 && useradd -m -s /bin/bash www
COPY app /app
RUN chown -R www:www /app
ENV HOST=0.0.0.0 PORT=5000
EXPOSE 5000
USER www
CMD ["python", "/app/app.py"]
