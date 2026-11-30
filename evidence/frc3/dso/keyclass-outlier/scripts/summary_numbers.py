import json
import statistics as st


def rng(xs):
    xs = sorted(xs)
    return xs[0], xs[len(xs) // 2], xs[-1]


for tag in ("current", "bridge"):
    a = json.load(open(f"/work/evidence/frc3/dso/keyclass-outlier/{tag}/analysis.json"))
    print("==", tag)
    for exp in ("limb2", "negctl"):
        rows = [r for r in a if r["exp"] == exp and r["mode"] == "fixed"]
        rt = [r["raw_t"] for r in rows]
        mt = [r["max_abs_t"]["t"] for r in rows]
        wt = [r["winsor75_t"] for r in rows]
        fires = [r for r in rows if r["state"] == 0]
        print("  %s n=%d fires=%d" % (exp, len(rows), len(fires)))
        print("    raw t   min/med/max %+.3f %+.3f %+.3f" % rng(rt))
        print("    max|t|  min/med/max %+.2f %+.2f %+.2f" % rng(mt))
        print("    winsor  min/med/max %+.2f %+.2f %+.2f" % rng(wt))
        print("    winsor + / -: %d / %d ; Stouffer %+.2f" % (
            sum(1 for x in wt if x > 0), sum(1 for x in wt if x < 0),
            sum(wt) / (len(wt) ** 0.5)))
        for r in fires:
            print("    FIRE run=%d cpu=%d raw=%+.3f max=%+.2f winsor=%+.2f" % (
                r["run"], r["cpu"], r["raw_t"], r["max_abs_t"]["t"], r["winsor75_t"]))
