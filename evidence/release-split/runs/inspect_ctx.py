import json
import sys
from pathlib import Path

sys.path.insert(0, "forensics/tools")
import ct_release_gate as gate  # noqa: E402

RUN = Path("forensics/ct-release-gate/runs/2029c25a6ad2fc85")
WANT = set(sys.argv[1:])
rep = json.load(open(RUN / "report.json"))
for row in rep["rows"]:
    if WANT and row["name"] not in WANT:
        continue
    log = RUN / "logs" / f"{row['name']}.log"
    if not log.is_file():
        continue
    seen = set()
    for frames in gate.iter_contexts_addressed(log):
        top = frames[0].text
        if top in seen:
            continue
        seen.add(top)
        chain = " <- ".join(f.text for f in frames[1:5])
        print(f"{row['name']}: {top}")
        print(f"    <- {chain}")
