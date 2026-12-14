FROM python:3.12-slim AS gliner

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HF_HUB_DISABLE_TELEMETRY=1

RUN pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu "torch==2.9.1" \
    && pip install --no-cache-dir "gliner2[local]==2.2.0"

RUN python -c 'from huggingface_hub import snapshot_download; snapshot_download("fastino/gliner2-privacy-filter-PII-multi", revision="1cb4166094dc58fa8d836429f060d6c95f62b495", local_dir="/opt/gliner-model", allow_patterns=["*.json", "model.safetensors"])'

ENV DETECTOR_MODEL=gliner \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1
COPY deploy/gliner/server.py /app/server.py
USER 10001:10001
EXPOSE 8090
CMD ["python", "/app/server.py"]

FROM python:3.12-slim AS weights
WORKDIR /download
COPY deploy/gliner/model.json deploy/gliner/download_model.py ./
RUN python download_model.py

FROM python:3.12-slim AS runtime
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HF_HUB_OFFLINE=1 \
    TOKENIZERS_PARALLELISM=false
RUN pip install --no-cache-dir --only-binary=:all: \
    onnxruntime==1.24.3 tokenizers==0.23.3 numpy==2.4.2

FROM runtime AS distilbert
ENV DETECTOR_MODEL=distilbert
COPY --from=weights /download/checkpoint /opt/distilbert
COPY deploy/gliner/server.py deploy/gliner/distilbert.py deploy/gliner/context_rules.py deploy/gliner/transcript_rules.py /app/
USER 10001:10001
EXPOSE 8090
CMD ["python", "/app/server.py"]
