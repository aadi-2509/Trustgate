ARG BASE_IMAGE
FROM ${BASE_IMAGE}

RUN apk upgrade --no-cache

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY health.json /app/health.json

RUN chmod 444 /app/health.json

USER 10001:10001

EXPOSE 8080

CMD ["python", "-m", "http.server", "8080", "--bind", "0.0.0.0", "--directory", "/app"]
