#!/usr/bin/env python3
"""Merge Valgrind XML memcheck reports into one report for frc3_classify.py.

Valgrind's <unique> ids are per-run.  This renumbers them per (input, unique),
keeps the <errorcounts> multiplicity from each input, and emits one
<valgrindoutput> with the union of <error> elements.  Only the elements the
classifier reads (<errorcounts>, <error>/<kind>/<what>/<stack>/<frame>) are
carried; everything else is dropped deliberately.

usage: merge_xml.py OUT.xml IN1.xml [IN2.xml ...]
"""
import sys
import xml.etree.ElementTree as ET


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    out_path, inputs = argv[1], argv[2:]

    root = ET.Element("valgrindoutput")
    ET.SubElement(root, "protocolversion").text = "4"
    ET.SubElement(root, "protocoltool").text = "memcheck"
    counts = ET.SubElement(root, "errorcounts")

    next_id = 0
    for path in inputs:
        r = ET.parse(path).getroot()
        src_counts = {}
        ec = r.find("errorcounts")
        if ec is not None:
            for pair in ec.findall("pair"):
                uid = pair.findtext("unique")
                if uid is not None:
                    src_counts[uid] = int(pair.findtext("count") or "1")
        for e in r.findall("error"):
            old = e.findtext("unique")
            new = f"0x{next_id:x}"
            next_id += 1
            n = e.find("unique")
            if n is not None:
                n.text = new
            root.append(e)
            pair = ET.SubElement(counts, "pair")
            ET.SubElement(pair, "count").text = str(src_counts.get(old, 1))
            ET.SubElement(pair, "unique").text = new

    tree = ET.ElementTree(root)
    tree.write(out_path, encoding="utf-8", xml_declaration=True)
    print(f"wrote {out_path}: {next_id} error elements from {len(inputs)} inputs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
