#!/usr/bin/env python3
"""TLS-HYBRID-INTEROP driver — cross-implementation TLS 1.3 for RFC 10024 groups.

The candidate side is `forensics/tls-hybrid/tls_peer.c`, a copy of the phase-17
matrix peer with group selection and negotiated-group reporting. The peer side is
the host's independent OpenSSL 4.1.1 CLI, run from a bundled glibc closure inside
the court (see OPENSSL.md / INTEROP.md for the independence argument).

Two directions are exercised for each group:

  client : candidate client  <- peer `openssl s_server`
  server : candidate server  <- peer `openssl s_client`

Each run asserts, from both processes' own output:
  * the handshake completed on both sides,
  * the group actually negotiated is the requested hybrid (candidate via
    SSL_get_negotiated_group/SSL_get0_group_name; peer via its own "Negotiated
    TLS1.3 group" line or the ServerHello NamedGroup in `-trace`),
  * one fixed 15-byte application record round-trips in both directions,
  * and (server direction) a peer offering a hybrid the candidate does not
    implement fails cleanly rather than negotiating something else.

This is a wire-interoperability result. It is not a downgrade-resistance proof:
both endpoints are configured with a single group list, which removes the
negotiation choice rather than testing resistance to an active attacker.
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time

APP = b"ping-over-tls13"

GROUP_IDS = {
    "X25519MLKEM768": 4588,      # 0x11EC
    "SecP256r1MLKEM768": 4587,   # 0x11EB
    "SecP384r1MLKEM1024": 4589,  # 0x11ED
    "secp256r1": 23,             # 0x0017
    "secp384r1": 24,             # 0x0018
    "secp521r1": 25,             # 0x0019
    "x448": 30,                  # 0x001E
}
DEFAULT_GROUPS = "X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024"
UNIMPLEMENTED_PEER_GROUP = "curveSM2MLKEM768"  # peer has it; candidate group table does not


def peer_argv(bundle):
    return [os.path.join(bundle, "ld.so"),
            "--library-path", os.path.join(bundle, "lib"),
            os.path.join(bundle, "bin", "openssl")]


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def connect_retry(port, deadline):
    last = None
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=1.0)
            s.settimeout(None)  # a timeout leaves the fd non-blocking; the handshake needs blocking I/O
            return s
        except OSError as e:
            last = e
            time.sleep(0.05)
    raise RuntimeError("peer s_server never accepted a connection: %r" % (last,))


def kv(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def server_hello_group(trace_text):
    """The NamedGroup in the ServerHello's key_share, from `s_server -trace`.

    The NIST curves print an alias before the codepoint
    (`NamedGroup: secp256r1 (P-256) (23)`), which the optional group tolerates.
    """
    idx = trace_text.find("ServerHello")
    if idx < 0:
        return None
    m = re.search(r"NamedGroup:\s*([A-Za-z0-9]+)(?:\s*\([^)]*\))?\s*\((\d+)\)",
                  trace_text[idx:])
    if not m:
        return None
    return (m.group(1), int(m.group(2)))


# OpenSSL's `s_client` names the derived ephemeral curve in `Peer Temp Key` for classical
# groups; map the curve name back to the TLS group name.
PEER_CURVE_GROUP = {
    "prime256v1": "secp256r1",
    "secp384r1": "secp384r1",
    "secp521r1": "secp521r1",
    "X448": "x448",
}


def stop(p):
    if p is None:
        return
    try:
        p.terminate()
        p.wait(timeout=3)
    except Exception:
        try:
            p.kill()
            p.wait(timeout=2)
        except Exception:
            pass


def run_case(cand_peer, cand_env, bundle, cert, key, outdir, direction, group,
             peer_group=None, cand_group=None):
    peer_group = peer_group or group
    cand_group = cand_group or group
    name = "%s-%s" % (direction, group)
    cand_path = os.path.join(outdir, name + ".candidate.txt")
    peer_path = os.path.join(outdir, name + ".peer.txt")
    srv = None
    lsock = None
    lsock_fd = None
    try:
        if direction == "client":
            port = free_port()
            with open(peer_path, "wb") as plog:
                srv = subprocess.Popen(
                    peer_argv(bundle) + ["s_server", "-accept", "127.0.0.1:%d" % port,
                                         "-cert", cert, "-key", key, "-tls1_3",
                                         "-groups", peer_group, "-naccept", "1", "-trace"],
                    stdin=subprocess.PIPE, stdout=plog, stderr=subprocess.STDOUT)
                # the bytes the peer server sends to the candidate client
                srv.stdin.write(APP)
                srv.stdin.flush()
                try:
                    sock = connect_retry(port, time.time() + 8)
                except Exception as e:
                    return {"case": name, "result": "FAIL", "reason": str(e)}
                cp = subprocess.Popen(
                    [cand_peer, "client", str(sock.fileno()), cert, key, cand_group],
                    pass_fds=(sock.fileno(),), stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, env=cand_env)
                sock.close()
                try:
                    ctext = cp.communicate(timeout=20)[0].decode("utf-8", "replace")
                except subprocess.TimeoutExpired:
                    cp.kill()
                    ctext = cp.communicate()[0].decode("utf-8", "replace")
                time.sleep(0.3)
                stop(srv)
            with open(peer_path, "r", errors="replace") as f:
                ptext = f.read()
            peer_group_seen = server_hello_group(ptext)
            peer_received = APP.decode() in ptext
            peer_finished = "server accepts that finished" in ptext
        else:
            lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            lsock.bind(("127.0.0.1", 0))
            lsock.listen(2)
            port = lsock.getsockname()[1]
            with open(peer_path, "wb") as plog:
                srv = subprocess.Popen(
                    peer_argv(bundle) + ["s_client", "-connect", "127.0.0.1:%d" % port,
                                         "-tls1_3", "-groups", peer_group, "-ign_eof"],
                    stdin=subprocess.PIPE, stdout=plog, stderr=subprocess.STDOUT)
                srv.stdin.write(APP)
                srv.stdin.flush()
                lsock.settimeout(8)
                try:
                    conn, _ = lsock.accept()
                except Exception as e:
                    return {"case": name, "result": "FAIL",
                            "reason": "peer s_client never connected: %r" % (e,)}
                conn.settimeout(None)
                cp = subprocess.Popen(
                    [cand_peer, "server", str(conn.fileno()), cert, key, cand_group],
                    pass_fds=(conn.fileno(),), stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, env=cand_env)
                conn.close()
                lsock.close()
                lsock = None
                try:
                    ctext = cp.communicate(timeout=20)[0].decode("utf-8", "replace")
                except subprocess.TimeoutExpired:
                    cp.kill()
                    ctext = cp.communicate()[0].decode("utf-8", "replace")
                time.sleep(0.3)
                stop(srv)
            with open(peer_path, "r", errors="replace") as f:
                ptext = f.read()
            m = re.search(r"Negotiated TLS1\.3 group:\s*([A-Za-z0-9]+)", ptext)
            if m:
                peer_group_seen = (m.group(1), GROUP_IDS.get(m.group(1)))
            else:
                # OpenSSL prints ``Peer Temp Key: ECDH, prime256v1, 256 bits`` for the
                # classical curves instead of a ``Negotiated TLS1.3 group`` line.
                mt = re.search(r"Peer Temp Key: ECDH,\s*([A-Za-z0-9]+),", ptext)
                if mt:
                    name = PEER_CURVE_GROUP.get(mt.group(1), mt.group(1))
                    peer_group_seen = (name, GROUP_IDS.get(name))
            peer_received = APP.decode() in ptext
            peer_finished = "New, TLSv1.3, Cipher is" in ptext
    finally:
        stop(srv)
        if lsock is not None:
            lsock.close()

    with open(cand_path, "w") as f:
        f.write(ctext)

    d = kv(ctext)
    want = GROUP_IDS[group]
    # The interop claim is about what the two implementations negotiated on the wire,
    # confirmed independently by the peer. Since the R1 repair the candidate's own
    # accessors (SSL_get_negotiated_group via SSL_ctrl id 134, and SSL_get0_group_name)
    # are a second witness: a successful case must report the requested group name.
    reports_group = d.get("handshake.group_name") == group
    checks = {
        "candidate_handshake": d.get("handshake.ret") == "1",
        "candidate_app_match": d.get("app.match") == "1",
        "candidate_reports_group": reports_group,
        "peer_saw_same_group": peer_group_seen == (group, want),
        "peer_received_app": peer_received,
        "peer_finished": bool(peer_finished),
    }
    api = {
        "group_id": d.get("handshake.group_id"),
        "group_name": d.get("handshake.group_name"),
        "reports_group": reports_group,
    }
    result = "PASS" if all(checks.values()) else "FAIL"
    return {"case": name, "result": result, "checks": checks,
            "candidate_negotiated_group_api": api, "peer_group_seen": peer_group_seen,
            "candidate": d}


def run_negative(cand_peer, cand_env, bundle, cert, key, outdir):
    """Peer offers curveSM2MLKEM768; candidate server implements only X25519MLKEM768.

    A successful handshake here would be a silent downgrade/acceptance of a group
    the candidate was not asked for; the expected outcome is a clean failure.
    """
    group = "negative"
    name = "server-negative-curveSM2"
    cand_path = os.path.join(outdir, name + ".candidate.txt")
    peer_path = os.path.join(outdir, name + ".peer.txt")
    srv = None
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(2)
    port = lsock.getsockname()[1]
    ctext = ""
    try:
        with open(peer_path, "wb") as plog:
            srv = subprocess.Popen(
                peer_argv(bundle) + ["s_client", "-connect", "127.0.0.1:%d" % port,
                                     "-tls1_3", "-groups", UNIMPLEMENTED_PEER_GROUP,
                                     "-ign_eof"],
                stdin=subprocess.PIPE, stdout=plog, stderr=subprocess.STDOUT)
            srv.stdin.write(APP)
            srv.stdin.flush()
            lsock.settimeout(8)
            try:
                conn, _ = lsock.accept()
            except Exception as e:
                return {"case": name, "result": "FAIL",
                        "reason": "peer s_client never connected: %r" % (e,)}
            conn.settimeout(None)
            cp = subprocess.Popen(
                [cand_peer, "server", str(conn.fileno()), cert, key, "X25519MLKEM768"],
                pass_fds=(conn.fileno(),), stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, env=cand_env)
            conn.close()
            lsock.close()
            lsock = None
            try:
                ctext = cp.communicate(timeout=20)[0].decode("utf-8", "replace")
            except subprocess.TimeoutExpired:
                cp.kill()
                ctext = cp.communicate()[0].decode("utf-8", "replace")
            time.sleep(0.3)
            stop(srv)
    finally:
        stop(srv)
        if lsock is not None:
            lsock.close()

    with open(cand_path, "w") as f:
        f.write(ctext)
    d = kv(ctext)
    with open(peer_path, "r", errors="replace") as f:
        ptext = f.read()

    # Clean failure: candidate did not complete a handshake and did not exchange data.
    checks = {
        "candidate_handshake_failed": d.get("handshake.ret", "1") != "1",
        "candidate_no_app": d.get("app.exchanged") == "0",
        "peer_did_not_negotiate_group": "Negotiated TLS1.3 group:" not in ptext,
    }
    return {"case": name, "result": "PASS" if all(checks.values()) else "FAIL",
            "checks": checks, "candidate": d}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--peer-bundle", required=True)
    ap.add_argument("--candidate-peer", required=True)
    ap.add_argument("--candidate-lib", required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--outdir", required=True)
    ap.add_argument(
        "--groups",
        default=DEFAULT_GROUPS,
        help="comma-separated group names to exercise in both directions "
        "(default: the RFC 10024 hybrids)",
    )
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    cand_env = dict(os.environ)
    cand_env["LD_LIBRARY_PATH"] = args.candidate_lib
    cand_env.pop("OPENSSL_MODULES", None)

    results = []
    for group in [g.strip() for g in args.groups.split(",") if g.strip()]:
        if group not in GROUP_IDS:
            raise SystemExit("unknown group %r (known: %s)"
                             % (group, ", ".join(sorted(GROUP_IDS))))
        for direction in ("client", "server"):
            results.append(run_case(args.candidate_peer, cand_env, args.peer_bundle,
                                    args.cert, args.key, args.outdir, direction, group))
    results.append(run_negative(args.candidate_peer, cand_env, args.peer_bundle,
                                args.cert, args.key, args.outdir))

    for r in results:
        print(json.dumps(r, sort_keys=True))
    bad = [r for r in results if r["result"] != "PASS"]
    print("SUMMARY total=%d pass=%d fail=%d" %
          (len(results), len(results) - len(bad), len(bad)))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
