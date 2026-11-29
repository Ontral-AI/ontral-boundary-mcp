ARG BASE=python:3.12-slim@sha256:558bb81cf74f2d2d82ca9f2722c5f930d4357db703cc293574c77ac1d3198a61
FROM ${BASE}
WORKDIR /app
COPY app/ /app/
EXPOSE 8080
CMD ["sh", "/app/service.sh"]
