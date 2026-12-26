# SOCmation image: one image, two services (worker and web), selected by the compose command.
# Endpoints, credentials and trust anchors are runtime configuration (mounted config, env file, certs),
# so changing the Wazuh address never requires rebuilding this image.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Runtime dependencies from the lock file, without the test-only packages.
COPY requirements-lock.txt ./
RUN grep -vE '^(pytest|hypothesis|iniconfig|pluggy|sortedcontainers)==' requirements-lock.txt > /tmp/runtime.txt \
    && pip install -r /tmp/runtime.txt \
    && rm /tmp/runtime.txt

# Run from the source tree (not pip install .): PROJECT_ROOT and the Alembic scripts are resolved
# relative to app/socmation, exactly as in development.
ENV PYTHONPATH=/app/app
COPY app ./app

# Model artifacts are verified against the SHA-256 values in the configuration at load time.
COPY models ./models
COPY config ./config
# Streamlit theme (light and dark palettes), local font faces and server options for the web service.
COPY .streamlit ./.streamlit

RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin socmation \
    && mkdir -p /app/data /app/certs \
    && chown socmation:socmation /app/data
USER socmation

VOLUME ["/app/data"]
EXPOSE 8501
CMD ["python", "-m", "socmation.worker"]
