# syntax=docker/dockerfile:1
# ONE PLACE FOR THE PYTHON VERSION. Both stages and the copied site-packages path
# below derive from this argument, because they have to agree: the build stage
# installs into the interpreter's own directory, and the runtime stage copies from
# exactly there. With a separate literal in the COPY, a Renovate bump of the FROM
# lines leaves the path behind and the build fails ("failed to compute cache key
# ... not found") -- as it did in fastapi-auth-saml-federated with Python 3.15.
ARG PYTHON_VERSION=3.14

FROM python:${PYTHON_VERSION}-slim AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
# uv for fast, reproducible installs
COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /usr/local/bin/uv
COPY pyproject.toml README.md ./
COPY src ./src
# No system dependency: JOSE (joserfc), not XML — no xmlsec1 needed.
RUN uv pip install --system --no-cache ".[redis,postgres]"
RUN rm -f /usr/local/bin/uv

FROM python:${PYTHON_VERSION}-slim AS runtime
# An ARG declared before the first FROM is outside every stage; naming it again
# brings it into this one. Without this line the path below expands to "python".
ARG PYTHON_VERSION
ENV PYTHONUNBUFFERED=1
COPY --from=build /usr/local/lib/python${PYTHON_VERSION}/site-packages /usr/local/lib/python${PYTHON_VERSION}/site-packages
COPY --from=build /usr/local/bin /usr/local/bin
WORKDIR /app
# Smoke check baked in: the package imports cleanly.
RUN python -c "from fastapi_auth import openid; print('import ok', openid.__version__)"
CMD ["python", "-c", "from fastapi_auth import openid; print('fastapi-auth-openid-federated', openid.__version__)"]
