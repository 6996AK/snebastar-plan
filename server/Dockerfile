FROM python:3.12-slim
WORKDIR /opt/snebastar
COPY server/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && groupadd -g 10001 sneba && useradd -u 10001 -g 10001 -M sneba && mkdir /data && chown 10001:10001 /data
COPY index.html ./index.html
COPY server/app.py server/icon.svg ./server/
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8787
CMD ["uvicorn","server.app:app","--host","0.0.0.0","--port","8787","--no-proxy-headers"]
