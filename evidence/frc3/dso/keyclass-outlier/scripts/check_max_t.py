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
        dm = [r.get("dudect_max_t") for r in rows if r.get("dudect_max_t") is not None]
        print("  %s n=%d dudect_max_t nonnull=%d" % (exp, len(rows), len(dm)))
        print("    dudect max t min/med/max %+.2f %+.2f %+.2f" % rng(dm))
        for r in rows:
            red = r["max_abs_t"]["t"]
            dmx = r.get("dudect_max_t")
            if dmx is not None and abs(red - dmx) > 2.0:
                print("    DIFF run=%d cpu=%d state=%s reducer_max=%+.2f dudect_max=%+.2f raw=%+.3f" % (
                    r["run"], r["cpu"], r["state"], red, dmx, r["raw_t"]))
