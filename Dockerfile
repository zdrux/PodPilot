FROM registry.access.redhat.com/ubi9/python-312@sha256:f3959363d949bb0b7495ffb1c7e3caa36bdbbd665a602fcfee946c46c21f3355

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/opt/app-root/src/apps/api/src:/opt/app-root/src/packages/openshift-client/src:/opt/app-root/src/packages/diagnostics/src \
    PODPILOT_WEB_DIR=/opt/app-root/src/apps/web

WORKDIR /opt/app-root/src

COPY requirements.lock pip.config* /tmp/
RUN cp /tmp/requirements.lock ./requirements.lock && \
    PIP_CONFIG_FILE=/tmp/pip.config \
    python -m pip install --no-cache-dir --progress-bar off --require-hashes -r requirements.lock && \
    rm -f /tmp/pip.config /tmp/requirements.lock

COPY pyproject.toml ./pyproject.toml
COPY apps/api ./apps/api
COPY apps/web ./apps/web
COPY packages/openshift-client ./packages/openshift-client
COPY packages/diagnostics ./packages/diagnostics

USER 0

RUN mkdir -p /var/lib/podpilot && \
    chgrp -R 0 /opt/app-root/src /var/lib/podpilot && \
    chmod -R g=u /opt/app-root/src /var/lib/podpilot

USER 1001

EXPOSE 8080

CMD ["uvicorn", "podpilot_api.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-access-log"]
