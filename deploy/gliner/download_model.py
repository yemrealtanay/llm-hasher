"""Fetch only the pinned public model data while building the image."""
import hashlib
import json
from pathlib import Path
import shutil
import time
from urllib.request import urlopen


def download(path, url, digest):
    for attempt in range(3):
        try:
            with urlopen(url, timeout=90) as response, path.open("wb") as output:
                shutil.copyfileobj(response, output)
            with path.open("rb") as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != digest:
                    raise ValueError("Checksum mismatch")
            return
        except (OSError, ValueError) as error:
            print(f"Download of {path.name} failed ({type(error).__name__})", flush=True)
            if attempt == 2:
                raise RuntimeError(f"Could not verify {path.name}") from None
            time.sleep(2 ** attempt)


model = json.loads(Path("model.json").read_text())
root = Path("checkpoint")
root.mkdir(exist_ok=True)
base = f"https://huggingface.co/{model['repo']}/resolve/{model['revision']}"
for name, digest in model["files"].items():
    download(root / Path(name).name, f"{base}/{name}", digest)
