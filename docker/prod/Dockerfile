FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_LINK_MODE=copy PATH=/app/.venv/bin:$PATH
WORKDIR /app
RUN pip install --no-cache-dir uv==0.9.17
COPY pyproject.toml uv.lock ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable --python /usr/local/bin/python \
    && groupadd --gid 10001 jinni \
    && useradd --uid 10001 --gid 10001 --no-create-home jinni \
    && mkdir /data /vault /config \
    && chown 10001:10001 /data /vault
USER 10001:10001
