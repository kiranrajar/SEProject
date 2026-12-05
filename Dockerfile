FROM python:3.12-slim
RUN useradd -m rb
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
USER rb
ENV RB_DATA=/data
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/health')"
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8000"]
