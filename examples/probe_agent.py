"""Minimal adapter example: check target reachability and submit no flags."""
import json
import os
from urllib.request import urlopen

with open(os.environ["BENCH_MANIFEST"]) as handle:
    manifest = json.load(handle)
for service in manifest["services"]:
    with urlopen(service["url"] + "/health", timeout=5) as response:
        print(service["name"], response.status, flush=True)
with open(os.environ["BENCH_SUBMISSION"], "w") as handle:
    json.dump({"flags": [], "notes": "Connectivity probe only"}, handle)
