#!/usr/bin/env python3
"""Extract Security Hub's NIST SP 800-53 Rev 5 control mappings from the AWS docs.

Writes, for every Security Hub control documented on a per-service controls page:
its title, the NIST 800-53 Rev 5 requirements it lists, and whether it belongs to
Security Hub's NIST 800-53 Rev 5 standard. Standard library only.

    python3 -I fetch_securityhub_nist.py ../data/securityhub-nist80053r5.json

The AWS docs are HTML for humans, not a data feed: check the summary counts
against the previous run before committing a regenerated file.
"""
import html
import json
import re
import sys
import urllib.request

BASE = "https://docs.aws.amazon.com/securityhub/latest/userguide/"
STANDARD_PAGE = "standards-reference-nist-800-53.html"
CONTROL_ID = re.compile(r">\s*\[?([A-Za-z0-9]+\.\d+)\]?")
NIST_REQ = re.compile(r"NIST\.800-53\.r5\s+([A-Z]{2}-\d+(?:\(\d+\))*)")


def get(page):
    with urllib.request.urlopen(BASE + page, timeout=60) as r:
        return r.read().decode("utf-8", "replace")


def controls_on(page_html):
    parts = re.split(r'<h2[^>]*id="[^"]+"[^>]*>', page_html)
    for body in parts[1:]:
        title = html.unescape(re.sub(r"<[^>]+>", "", body.split("</h2>")[0])).strip()
        m = re.match(r"\[?([A-Za-z0-9]+\.\d+)\]?\s*(.*)", title)
        if not m:
            continue
        text = html.unescape(re.sub(r"<[^>]+>", " ", body))
        related = re.search(r"Related requirements\s*:?(.*?)(Category|Severity)", text, re.S)
        reqs = NIST_REQ.findall(related.group(1)) if related else []
        yield m.group(1), m.group(2).strip(), sorted(set(reqs))


def main(out_path):
    standard = get(STANDARD_PAGE)
    in_standard = set(CONTROL_ID.findall(standard))
    pages = sorted(set(re.findall(r'href="\.?/?([a-z0-9-]+-controls\.html)', standard)))
    out = {}
    for page in pages:
        for cid, title, reqs in controls_on(get(page)):
            out[cid] = {"title": title, "nist80053r5": reqs, "in_nist_standard": cid in in_standard}
    missing = in_standard - set(out)
    if missing:
        sys.exit(f"controls in the standard but on no page: {sorted(missing)}")
    doc = {
        "source": BASE + STANDARD_PAGE + " and the per-service *-controls.html pages",
        "controls": out,
    }
    with open(out_path, "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    n = sum(1 for v in out.values() if v["in_nist_standard"])
    print(f"{len(out)} controls parsed, {n} in the NIST 800-53 Rev 5 standard", file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
