FROM python:3.12-slim
WORKDIR /srv
COPY pyproject.toml .
COPY openresolve openresolve
COPY config config
RUN pip install --no-cache-dir ".[server,postgres]"
EXPOSE 8000
CMD ["uvicorn", "openresolve.main:app", "--host", "0.0.0.0", "--port", "8000"]
