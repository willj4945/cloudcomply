#!/usr/bin/env python3
"""Generate the Prowler parity sheet (docs/cloud-coverage/parity.csv).

Reads an unpacked Prowler wheel or sdist for a pinned release, plus the Security Hub
mapping written by fetch_securityhub_nist.py, and writes one row per AWS and
Kubernetes check. Standard library only; never run at build time.

    python3 -I gen_parity.py <unpacked-prowler-dir> ../data/securityhub-nist80053r5.json ../parity.csv

If the output file already exists, its disposition and disposition_reason columns
are kept for every check still present, so hand-made triage survives a re-pin.

Columns:
  nist80053r5      precise Rev 5 controls: Prowler's own Rev 5 mapping, plus those
                   of the Security Hub controls Prowler maps the check to (via FSBP)
  nist_route       prowler, securityhub, both, ksi-only or none
  ksi              FedRAMP 20x KSIs listing the check. A KSI names ~10 controls, so
                   this is a candidate list for review, never a scored mapping
  disposition      securityhub if a mapped Security Hub control is in the NIST
                   standard, else ingest; native and wont are set by hand
"""
import collections
import csv
import glob
import json
import os
import re
import sys

PROVIDERS = ("aws", "kubernetes")
FIELDS = [
    "provider", "check_id", "service", "severity", "securityhub_controls",
    "nist80053r5", "nist_route", "ksi", "disposition", "disposition_reason",
]


def load(path):
    with open(path) as f:
        return json.load(f)


def checks(root, provider):
    out = {}
    for m in glob.glob(os.path.join(root, f"prowler/providers/{provider}/services/*/*/*.metadata.json")):
        md = load(m)
        out[md["CheckID"]] = md
    return out


def prowler_r5(compliance):
    """Prowler's own mapping. Its requirement IDs are subparts (ac_2_3_a); the
    control comes from the SubSection attribute, e.g. "Account Management (AC-2)"."""
    m = collections.defaultdict(set)
    path = os.path.join(compliance, "aws/nist_800_53_revision_5_aws.json")
    for r in load(path)["Requirements"]:
        sub = (r.get("Attributes") or [{}])[0].get("SubSection", "")
        ctrl = re.search(r"\(([A-Z]{2}-\d+(?:\(\d+\))?)\)", sub)
        for c in r["Checks"]:
            if ctrl:
                m[c].add(ctrl.group(1))
    return m


def fsbp(compliance):
    m = collections.defaultdict(set)
    path = os.path.join(compliance, "aws/aws_foundational_security_best_practices_aws.json")
    for r in load(path)["Requirements"]:
        for c in r["Checks"]:
            m[c].add(r["Id"])
    return m


def ksi(compliance, provider):
    m = collections.defaultdict(set)
    for r in load(os.path.join(compliance, "fedramp_20x_ksi_2026.json"))["requirements"]:
        for c in (r.get("checks") or {}).get(provider, []):
            m[c].add(r["id"])
    return m


def existing(path):
    if not os.path.exists(path):
        return {}
    with open(path, newline="") as f:
        return {(r["provider"], r["check_id"]): r for r in csv.DictReader(f)}


def control_key(c):
    fam, rest = c.split("-", 1)
    nums = [int(n) for n in re.findall(r"\d+", rest)]
    return fam, nums


def main(root, sh_path, out_path):
    compliance = os.path.join(root, "prowler/compliance")
    sh = load(sh_path)["controls"]
    p_r5, fs, keep = prowler_r5(compliance), fsbp(compliance), existing(out_path)
    rows = []
    for provider in PROVIDERS:
        k = ksi(compliance, provider)
        for cid, md in sorted(checks(root, provider).items()):
            sh_ids = sorted(fs.get(cid, ()))
            via_sh = set().union(*(sh[i]["nist80053r5"] for i in sh_ids if i in sh)) if sh_ids else set()
            via_p = p_r5.get(cid, set())
            route = {(True, True): "both", (True, False): "prowler", (False, True): "securityhub"}.get(
                (bool(via_p), bool(via_sh)), "ksi-only" if k.get(cid) else "none")
            in_std = any(sh.get(i, {}).get("in_nist_standard") for i in sh_ids)
            row = {
                "provider": provider,
                "check_id": cid,
                "service": md["ServiceName"],
                "severity": md["Severity"],
                "securityhub_controls": " ".join(sh_ids),
                "nist80053r5": " ".join(sorted(via_p | via_sh, key=control_key)),
                "nist_route": route,
                "ksi": " ".join(sorted(k.get(cid, ()))),
                "disposition": "securityhub" if in_std else "ingest",
                "disposition_reason": "",
            }
            prev = keep.get((provider, cid))
            if prev:
                row["disposition"] = prev["disposition"]
                row["disposition_reason"] = prev["disposition_reason"]
            rows.append(row)
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    by = collections.Counter((r["provider"], r["nist_route"]) for r in rows)
    print(f"{len(rows)} rows", dict(sorted(by.items())), file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
