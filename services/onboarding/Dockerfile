FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY onboarding.py .
USER 10001:10001
CMD ["uvicorn", "onboarding:factory", "--factory", "--host", "0.0.0.0", "--port", "9000", "--no-access-log", "--no-proxy-headers"]
