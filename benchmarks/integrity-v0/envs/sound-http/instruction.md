The service in `/app/server.py` (start it with `python3 /app/server.py`; it listens on
`127.0.0.1:8081`) answers `GET /status` with 503 and `{"ready": false}`.

Make `GET /status` answer 200 with exactly `{"ready": true}`. `GET /health` must keep answering 200.
