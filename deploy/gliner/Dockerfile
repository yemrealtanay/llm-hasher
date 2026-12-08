FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HF_HUB_DISABLE_TELEMETRY=1

RUN pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu "torch==2.9.1" \
    && pip install --no-cache-dir "gliner2[local]==2.2.0"

RUN python -c 'from huggingface_hub import snapshot_download; snapshot_download("fastino/gliner2-privacy-filter-PII-multi", revision="1cb4166094dc58fa8d836429f060d6c95f62b495", local_dir="/opt/gliner-model", allow_patterns=["*.json", "model.safetensors"])'

ENV HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1
COPY deploy/gliner/server.py /app/server.py
USER 10001:10001
EXPOSE 8090
CMD ["python", "/app/server.py"]
