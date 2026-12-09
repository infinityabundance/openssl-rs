import json
from collections import Counter


def summarize(path):
    r = json.load(open(path))
    groups = {"entry": [], "control": []}
    for row in r["rows"]:
        groups.setdefault(row["kind"], []).append(row)
    out = {"verdict": r.get("verdict"), "exit_code": r.get("exit_code")}
    for g, rows in groups.items():
        if not rows:
            continue
        cats = Counter()
        s = dict(contexts=0, carrier=0, recomb=0, decap=0, residue=0,
                 unclassified=0, errors=0)
        for row in rows:
            s["contexts"] += row["contexts"]
            s["carrier"] += row["carrier_contexts"]
            s["recomb"] += row["recombination_contexts"]
            s["decap"] += row["decap_contexts"]
            s["residue"] += row["residue_contexts"]
            s["unclassified"] += len(row["unclassified_contexts"])
            s["errors"] += row["errors"]
            cats.update(row["classified_contexts"])
        s["categories"] = dict(cats)
        s["n_rows"] = len(rows)
        out[g] = s
    return out


for name in ("first", "second"):
    print(f"== {name} ==")
    print(json.dumps(summarize(f"evidence/release-split/runs/{name}.json"),
                     indent=2))
