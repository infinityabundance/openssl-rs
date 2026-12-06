import json
from collections import Counter, defaultdict

w = json.load(open("evidence/release-split/runs/witnesses-147b7b72.json"))
sub = [x for x in w if x["dso_sha256"].startswith("147b7b72")]
print("distinct (category, attribution):")
c = Counter((x["category"], x["attribution"]) for x in sub)
for (cat, att), n in sorted(c.items()):
    print(f"  {n:2} {cat}: {att}")
print("top symbols per category:")
bycat = defaultdict(set)
for x in sub:
    bycat[x["category"]].add(x["pattern"])
for cat, pats in sorted(bycat.items()):
    print(f"  {cat} ({len(pats)}):")
    for p in sorted(pats):
        print("    " + p)
