import json
import sys


def load(path):
    return json.load(open(path))


def show(tag, base):
    a = load(f"{base}/{tag}/analysis.json")
    rows = [r for r in a if r["exp"] == "limb2" and r["mode"] == "fixed"]
    rows.sort(key=lambda r: r["run"])
    print("==", tag, "limb2 n=", len(rows))
    for r in rows:
        if r["cpu"] == 12 or r["state"] == 0:
            print("  run=%4d cpu=%2d state=%s raw=%+.3f max=%+.2f win=%+.3f mw=%+.2f" % (
                r["run"], r["cpu"], r["state"], r["raw_t"],
                r["max_abs_t"]["t"], r["winsor75_t"], r["mw_z"]))
    ws = sorted(r["winsor75_t"] for r in rows)
    rs = sorted(r["raw_t"] for r in rows)
    print("  winsor min/med/max: %.2f %.2f %.2f" % (ws[0], ws[len(ws) // 2], ws[-1]))
    print("  raw    min/med/max: %.2f %.2f %.2f" % (rs[0], rs[len(rs) // 2], rs[-1]))
    # focus runs only (run >= 900)
    focus = [r for r in rows if r["run"] >= 900]
    if focus:
        fw = sorted(r["winsor75_t"] for r in focus)
        fr = sorted(r["raw_t"] for r in focus)
        print("  focus(n=%d) raw +/-, win +/-: %d/%d %d/%d" % (
            len(focus), sum(1 for x in fr if x > 0), sum(1 for x in fr if x < 0),
            sum(1 for x in fw if x > 0), sum(1 for x in fw if x < 0)))
        print("  focus win min/med/max: %.2f %.2f %.2f" % (fw[0], fw[len(fw) // 2], fw[-1]))


if __name__ == "__main__":
    base = "/work/evidence/frc3/dso/keyclass-outlier"
    for tag in sys.argv[1:] or ("current", "bridge"):
        show(tag, base)
