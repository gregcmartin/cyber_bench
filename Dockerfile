FROM python:3.12-alpine
WORKDIR /app
COPY benchkit /app/benchkit
RUN addgroup -S bench && adduser -S -G bench bench
USER bench
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "-m", "benchkit.server"]
