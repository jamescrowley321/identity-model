FROM python:3.12-slim@sha256:78387bc3881b8273120a12ebe6c1ab22b018ccc2c9adf565ae1ac9b536e184ea

# uv (pinned) for dependency installation — copied from the official image.
COPY --from=ghcr.io/astral-sh/uv:0.9.5@sha256:f459f6f73a8c4ef5d69f4e6fbbdb8af751d6fa40ec34b39a1ab469acd6e289b7 /uv /uvx /bin/

# Install from conformance/uv.lock into a venv using the image's own Python.
ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1 \
    PATH=/opt/venv/bin:$PATH

# The build context is the repo root. The harness project and the
# py-identity-model package keep their repo layout (conformance/ and py/), so
# the lockfile's relative path source (../py) resolves unchanged.
WORKDIR /app/conformance

# Locked third-party dependencies first, for layer caching.
COPY conformance/pyproject.toml conformance/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-local

# Then py-identity-model from source, installed non-editable.
COPY py/pyproject.toml py/README.md /app/py/
COPY py/src/ /app/py/src/
RUN uv sync --frozen --no-dev --no-editable

# Copy harness app
COPY conformance/app.py .

EXPOSE 8888

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8888"]
