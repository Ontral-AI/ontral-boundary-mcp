ARG BASE=python:3.12-slim@sha256:558bb81cf74f2d2d82ca9f2722c5f930d4357db703cc293574c77ac1d3198a61
FROM ${BASE:-python:3.12-slim} AS a
FROM --platform=$BUILDPLATFORM python:3.12-slim-${TARGETARCH} AS b
FROM python:${BASE:+3.12}
WORKDIR /app
