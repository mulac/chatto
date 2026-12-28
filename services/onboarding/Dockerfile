FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN --mount=type=secret,id=build_ca,target=/etc/ssl/certs/ca-certificates.crt pip install --no-cache-dir -r requirements.txt
COPY --chmod=0444 onboarding.py pages.py origins.py ledger.py .
COPY --chmod=0555 web web
USER 10001:10001
CMD ["uvicorn", "onboarding:factory", "--factory", "--host", "0.0.0.0", "--port", "9000", "--no-access-log", "--no-proxy-headers"]
