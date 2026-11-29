# Reservation Lab. Base image pinned by digest (provenance: README.md, "Image pin").
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b

WORKDIR /app
COPY app/ /app/
COPY fixtures/ /app/fixtures/
RUN mkdir -p /data /logs/verifier
