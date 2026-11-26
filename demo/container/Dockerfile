# Intentionally outdated base image for security testing.
# Do not deploy this image to production.

FROM alpine:3.19.0

WORKDIR /app

COPY health.json /app/health.json

USER 65534:65534

CMD ["cat", "/app/health.json"]
