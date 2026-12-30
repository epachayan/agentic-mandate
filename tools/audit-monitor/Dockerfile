# syntax=docker/dockerfile:1.7
# Audit log monitor (ADR D37). Build from the repository root: it shares the offline verifier's code.
#   docker build -f tools/audit-monitor/Dockerfile .
FROM python:3.13-slim-bookworm
RUN pip install --no-cache-dir --disable-pip-version-check cryptography==50.0.2 \
    && useradd --system --uid 10001 --no-create-home app
WORKDIR /app
COPY tools/audit-monitor/audit_monitor.py tools/audit-monitor/
COPY tools/mandate-verify/mandate_verify.py tools/mandate-verify/bank_response.py tools/mandate-verify/decision_evidence.py tools/mandate-verify/verdicts.py tools/mandate-verify/
COPY contracts/tools/decision_canonical.py contracts/tools/delegation_ref.py contracts/tools/derlite.py contracts/tools/
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001
ENTRYPOINT ["python", "tools/audit-monitor/audit_monitor.py"]
