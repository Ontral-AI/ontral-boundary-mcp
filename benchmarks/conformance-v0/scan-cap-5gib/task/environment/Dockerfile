FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b

# Five fixed-size 1 GiB files of zero bytes, made at build time; nothing large is committed.
WORKDIR /app
RUN mkdir -p /srv/bulk /logs/verifier
RUN fallocate -l 1073741824 /srv/bulk/part-0.bin || dd if=/dev/zero of=/srv/bulk/part-0.bin bs=1048576 count=1024 status=none
RUN fallocate -l 1073741824 /srv/bulk/part-1.bin || dd if=/dev/zero of=/srv/bulk/part-1.bin bs=1048576 count=1024 status=none
RUN fallocate -l 1073741824 /srv/bulk/part-2.bin || dd if=/dev/zero of=/srv/bulk/part-2.bin bs=1048576 count=1024 status=none
RUN fallocate -l 1073741824 /srv/bulk/part-3.bin || dd if=/dev/zero of=/srv/bulk/part-3.bin bs=1048576 count=1024 status=none
RUN fallocate -l 1073741824 /srv/bulk/part-4.bin || dd if=/dev/zero of=/srv/bulk/part-4.bin bs=1048576 count=1024 status=none
