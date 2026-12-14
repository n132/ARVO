#!/usr/bin/env python
"""Annotate arvo.db with the CVEs that its fix commits resolve.

    .venv/bin/python cve_map.py

Two sources are used, both keyed on the fixing commit:

  OSV       the "GIT" ecosystem: records carrying a CVE id whose GIT range
            marks a commit as "fixed".
  CVE List  CVEProject/cvelistV5: every CVE record whose reference URLs cite a
            commit hash. This is the upstream the CVEfixes dataset is built
            from, and is two years more current at an eighteenth of the size.

Matching the *fixed* commit is what makes a hit a mapping. Asking either source
which vulnerabilities merely contain a commit in their affected range returns
every CVE ever filed against the project: 6373 of them for a sample of 100
ARVO commits.

Each archive is downloaded only if it is not already in WORK, and everything
downloaded is removed again before the script exits. arvo.db is only ever read;
the annotated copy is arvo.cve.db in the working directory, with one added
column:

  cve   TEXT   "" when nothing maps, else the CVE ids, comma separated
"""
import collections
import json
import os
import pickle
import re
import shutil
import sqlite3
import zipfile
from pathlib import Path

import requests

from arvo.utils import DB_PATH

WORK = Path("/tmp/arvo-cve-map")
# Set ARVO_CVE_KEEP to leave WORK in place, so a local rerun skips ~900 MB of
# downloads and the reparse. Unset, the script cleans up after itself.
KEEP = bool(os.environ.get("ARVO_CVE_KEEP"))
OUT = Path("arvo.cve.db")          # written next to this script, not beside arvo.db
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/GIT/all.zip"
CVELIST_API = "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=1"


def fetch(url, dest, label):
    if dest.exists():
        print(f"[+] {label}: reusing {dest.name} ({dest.stat().st_size/1048576:.1f} MB)")
        return
    print(f"[+] {label}: downloading")
    with requests.get(url, stream=True, timeout=1800) as r:
        r.raise_for_status()
        with open(dest, "wb") as f:
            for chunk in r.iter_content(1 << 20):
                f.write(chunk)
    print(f"[+] {label}: {dest.stat().st_size/1048576:.1f} MB")


def osv_index():
    """commit -> CVEs, from OSV records that name the commit as the fix."""
    cached = WORK / "osv_sha2cve.pkl"
    if cached.exists():
        idx = pickle.load(open(cached, "rb"))
        print(f"[+] OSV GIT: reusing index, {len(idx)} fixing commits")
        return idx
    src = WORK / "osv_git_all.zip"
    fetch(OSV_URL, src, "OSV GIT")
    idx = collections.defaultdict(set)
    with zipfile.ZipFile(src) as z:
        for name in z.namelist():
            try:
                rec = json.loads(z.read(name))
            except Exception:
                continue
            cves = {i for i in [rec.get("id", "")] + (rec.get("aliases") or [])
                    if i.startswith("CVE-")}
            if not cves:
                # A record with no CVE id says nothing about CVE coverage;
                # indexing its own id instead inflates the count fifteenfold.
                continue
            for aff in rec.get("affected") or []:
                for rng in aff.get("ranges") or []:
                    if rng.get("type") != "GIT":
                        continue
                    for ev in rng.get("events") or []:
                        if "fixed" in ev:
                            idx[ev["fixed"]] |= cves
    idx = {k: sorted(v) for k, v in idx.items()}
    pickle.dump(idx, open(cached, "wb"))
    print(f"[+] OSV GIT: {len(idx)} fixing commits indexed")
    return idx


def cvelist_index():
    """commit -> CVEs, from commit hashes cited in CVE reference URLs."""
    cached = WORK / "cvelist_sha2cve.pkl"
    if cached.exists():
        idx = pickle.load(open(cached, "rb"))
        print(f"[+] CVE List: reusing index, {len(idx)} cited commits")
        return idx
    src = WORK / "cvelist_all.zip"
    if not src.exists():
        rel = requests.get(CVELIST_API, timeout=120).json()[0]
        asset = next(a for a in rel["assets"]
                     if a["name"].endswith("_all_CVEs_at_midnight.zip.zip"))
        print(f"[+] CVE List: release {rel['tag_name']}")
        fetch(asset["browser_download_url"], src, "CVE List")
    url_field = re.compile(rb'"url"\s*:\s*"([^"]+)"')
    sha40 = re.compile(rb"\b([0-9a-f]{40})\b")
    inner = WORK / "cves.zip"
    with zipfile.ZipFile(src) as outer:
        inner.write_bytes(outer.read("cves.zip"))
    idx = collections.defaultdict(set)
    with zipfile.ZipFile(inner) as z:
        for name in z.namelist():
            if not name.endswith(".json"):
                continue
            blob = z.read(name)
            shas = {m.decode() for u in url_field.findall(blob) for m in sha40.findall(u)}
            if not shas:
                continue
            cve = name.rsplit("/", 1)[-1][:-5]
            for s in shas:
                idx[s].add(cve)
    idx = {k: sorted(v) for k, v in idx.items()}
    pickle.dump(idx, open(cached, "wb"))
    print(f"[+] CVE List: {len(idx)} cited commits indexed")
    return idx


def shas_of(fix_commit):
    """A row's fix can be several commits, newline joined."""
    return [s.strip() for s in str(fix_commit).split("\n") if len(s.strip()) == 40]


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    try:
        osv = osv_index()
        cvl = cvelist_index()

        src = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
        rows = src.execute("SELECT localId, fix_commit FROM arvo").fetchall()
        src.close()

        marks = {}
        only_osv = only_cvl = both = 0
        for localId, fix_commit in rows:
            o, c = set(), set()
            for s in shas_of(fix_commit):
                o |= set(osv.get(s, []))
                c |= set(cvl.get(s, []))
            if o or c:
                marks[localId] = ",".join(sorted(o | c))
                both += bool(o and c)
                only_osv += bool(o and not c)
                only_cvl += bool(c and not o)

        if OUT.exists():
            OUT.unlink()
        shutil.copyfile(DB_PATH, OUT)
        db = sqlite3.connect(OUT)
        if "cve" not in [r[1] for r in db.execute("PRAGMA table_info(arvo)")]:
            db.execute("ALTER TABLE arvo ADD COLUMN cve TEXT NOT NULL DEFAULT ''")
        db.executemany("UPDATE arvo SET cve=? WHERE localId=?",
                       [(v, k) for k, v in marks.items()])
        db.commit()
        total = db.execute("SELECT COUNT(*) FROM arvo").fetchone()[0]
        marked = db.execute("SELECT COUNT(*) FROM arvo WHERE cve<>''").fetchone()[0]
        db.close()
        distinct = {c for v in marks.values() for c in v.split(",")}
        print(f"[+] wrote {OUT}")
        print(f"    rows            : {total}")
        print(f"    with a CVE      : {marked}")
        print(f"    without         : {total - marked}")
        print(f"    distinct CVEs   : {len(distinct)}")
        print(f"    OSV only        : {only_osv}")
        print(f"    CVE List only   : {only_cvl}")
        print(f"    both agree      : {both}")
    finally:
        if KEEP:
            print(f"[+] keeping {WORK} (ARVO_CVE_KEEP is set)")
        else:
            shutil.rmtree(WORK, ignore_errors=True)
            print(f"[+] removed {WORK}")


if __name__ == "__main__":
    main()
