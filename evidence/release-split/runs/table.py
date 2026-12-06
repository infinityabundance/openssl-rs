import json

r = json.load(open("evidence/release-split/runs/second.json"))
for row in r["rows"]:
    cats = row["classified_contexts"]
    print(f"{row['name']:22} kind={row['kind']:7} mode={row['mode']:11} "
          f"ctx={row['contexts']} res={row['residue_contexts']} "
          f"car={row['carrier_contexts']} rec={row['recombination_contexts']} "
          f"dec={row['decap_contexts']} unc={len(row['unclassified_contexts'])} "
          f"cats={dict(cats)}")
