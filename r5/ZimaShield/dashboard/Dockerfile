ARG BASE_IMAGE=python@sha256:9358444059ed78e2975ada2c189f1c1a3144a5dab6f35bff8c981afb38946634
FROM ${BASE_IMAGE}
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && pip check
COPY *.py ./
COPY templates ./templates
COPY account_assets ./account_assets
COPY static ./static
ENTRYPOINT ["gunicorn","--bind","unix:/s/dashboard.sock","--workers","1","--threads","8","--timeout","300","--umask","007","app:app"]
