# Copyright (c) 2026 TrueSignal Deception. All rights reserved.
#
# Python template sensor. Build from the repository root:
#   docker build -f sdk/python/template/Dockerfile -t ts-sensor-python-template .
# Distroless Python (no shell, non-root); pinned by digest, bump deliberately.
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:72de1dda9d4c52c370e2ef2d93c28e3e1a8193c92058b7dfa42bace38a83d114
WORKDIR /app
COPY sdk/python/doppel_sdk/ /app/doppel_sdk/
COPY sdk/python/template/sensor.py /app/sensor.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 65532:65532
ENTRYPOINT ["python3", "/app/sensor.py"]
