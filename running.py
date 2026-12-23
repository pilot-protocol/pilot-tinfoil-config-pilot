#!/usr/bin/env python3
"""Is what runs a release of this repository, and can it go on proving that?

    python3 running.py [--repo OWNER/NAME] [--wait MINUTES] [--remember FILE] [FOLDER]

An enclave on Tinfoil proves itself with, among others, a statement of Tinfoil's that its release was fresh ("freshness witness").
One is made while the release is its repository's latest on GitHub, and is good for seven days. Tinfoil makes the next one after
five, for as long as it is the latest: one that stopped being it goes on until its last one ends, and one that never was cannot
be verified at all.
This asks the running service (its address is in tinfoil-config.yml or key-service.json) what it is, and compares:

  - an enclave: the measurement in its attestation report with the one published by the release it names, which must be good for
    ENOUGH more days (less means that a renewal is hours late) and stand in the public release file, not revoked;
  - the key service: the image digest in its attestation token with the one in the latest release's key-service.json.

With --remember, the key service is also held to what it said before, from outside its own project: the number of its ledger
never goes down, and the line of releases.jsonl it goes by is one of this folder's and never an earlier one. FILE keeps both
from one run to the next.

It compares and does not verify signatures: the owners' devices do that. Exit 1: they differ, or the service gives no
attestation. --wait allows for the minutes between publishing a release and deploying it. Standard library only.
"""
import base64, calendar, hashlib, json, os, pathlib, re, secrets, ssl, sys, time, urllib.error, urllib.request

args = sys.argv[1:]


def option(name, default):
    if name in args:
        i = args.index(name)
        value = args[i + 1]
        del args[i:i + 2]
        return value
    return default


def get(url, insecure=False):
    headers = {"User-Agent": "pilot-running-check"}
    if url.startswith("https://api.github.com/") and os.environ.get("GH_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    # The key service's certificate is its own on purpose: its attestation names the key. Nothing here is trusted.
    context = ssl._create_unverified_context() if insecure else None
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60, context=context) as r:
        return r.read()


WITNESS = "tinfoilsh/freshness-witness"
RELEASES = "https://raw.githubusercontent.com/pilot-protocol/pilot-tinfoil-config-keys/main/releases.jsonl"
GOOD_FOR = 7 * 86400
ENOUGH = 1.75


def release(repo, tag, asset):
    """A release's tag and one of its files. tag None: the latest."""
    rel = json.loads(get(f"https://api.github.com/repos/{repo}/releases/" + (f"tags/{tag}" if tag else "latest")))
    for a in rel["assets"]:
        if a["name"] == asset:
            return rel["tag_name"], json.loads(get(a["browser_download_url"]))
    raise LookupError(f"{repo} {rel['tag_name']} has no {asset}")


def latest(repo, asset):
    return release(repo, None, asset)


def fresh(repo, tag):
    """How many seconds longer Tinfoil's newest statement for a release is good; 0 when there is none."""
    rel = json.loads(get(f"https://api.github.com/repos/{repo}/releases/tags/{tag}"))
    url = next(a["browser_download_url"] for a in rel["assets"] if a["name"] == "tinfoil-deployment.json")
    digest = hashlib.sha256(get(url)).hexdigest()
    try:
        found = json.loads(get(f"https://api.github.com/repos/{WITNESS}/attestations/sha256:{digest}?per_page=100"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return 0
        raise
    at = [int(l["integratedTime"]) for a in found["attestations"] for l in (a.get("bundle") or {}).get("verificationMaterial", {}).get("tlogEntries", [])]
    return max(0, max(at, default=0) + GOOD_FOR - time.time())


def approved(measurement):
    """Whether the public release file allows a measurement now."""
    said = [e for e in (json.loads(l)["entry"] for l in get(RELEASES).splitlines()) if e.get("measurement") == measurement]
    return bool(said) and said[-1]["action"] == "allow"


def document(url):
    return json.loads(get(f"{url}/.well-known/tinfoil-attestation?nonce={secrets.token_hex(32)}"))


def named(url):
    """The release the enclave says it is."""
    return next(c["data"]["tag"] for c in document(url)["collateral"] if c["id"] == "code")


def enclave(url):
    """The launch measurement the enclave's report names."""
    doc = document(url)
    report = base64.b64decode(doc["cpu_evidence"]["report_base64"])
    if len(report) != 1184:
        raise ValueError("not an SEV-SNP report")
    return report[0x90:0xC0].hex()


def key_service(url):
    """The image digest the key service's token names."""
    body = get(f"{url}/v1/attestation", insecure=True).split(b".")[1]
    claims = json.loads(base64.urlsafe_b64decode(body + b"=" * (-len(body) % 4)))
    return claims["submods"]["container"]["image_digest"]


def compare(repo, folder):
    """(same, what to print)"""
    config = folder / "tinfoil-config.yml"
    if config.exists():
        url = re.search(r'SEALED_PUBLIC_URL: "([^"]+)"', config.read_text())[1]
        try:
            have, tag = enclave(url), named(url)
        except urllib.error.HTTPError as e:
            return False, f"{url} gives no attestation ({e.code})"
        except (urllib.error.URLError, OSError) as e:
            return False, f"{url} does not answer ({e})"
        want, days = release(repo, tag, "tinfoil-deployment.json")[1]["snp_measurement"], fresh(repo, tag) / 86400
        if have != want:
            return False, f"{url} runs {have}\nthe release it names, {tag}, is {want}"
        if not approved(have):
            return False, f"{url} runs {tag} ({have}), which the public release file does not allow"
        newest = latest(repo, "tinfoil-deployment.json")[0]
        text = f"{url} runs {tag} ({have}), good for {days:.1f} more days" + ("" if newest == tag else f"; the latest release is {newest}")
        return days >= ENOUGH, text
    url = json.loads((folder / "key-service.json").read_text())["address"]
    tag, rel = latest(repo, "key-service.json")
    want = rel["image_digest"]
    try:
        have = key_service(url)
    except urllib.error.HTTPError as e:
        return False, f"{url} gives no attestation ({e.code}); the latest release is {tag}"
    except (urllib.error.URLError, OSError) as e:
        return False, f"{url} does not answer ({e}); the latest release is {tag}"
    if have != want:
        return False, f"{url} runs {have}\nthe latest release {tag} is {want}"
    return True, f"{url} runs the latest release, {tag} ({have})"


def recent(alert):
    """An alert stays on for three days; it fails this check while it is new. One with no time is about now."""
    try:
        return time.time() - calendar.timegm(time.strptime(alert.split(" ")[-1], "%Y-%m-%dT%H:%MZ")) < 3 * 3600
    except ValueError:
        return True


def held(folder, memory):
    """(good, what to print): the key service's ledger and release line against the last ones seen."""
    url = json.loads((folder / "key-service.json").read_text())["address"]
    said = dict(l.split(": ", 1) for l in get(f"{url}/healthz", insecure=True).decode().splitlines() if ": " in l)
    last = json.loads(memory.read_text()) if memory.exists() else {}
    if "ledger" not in said:
        return not last, f"{url} names no ledger" + (f"; it was {last['ledger']}" if last else "")
    ledger, (seq, _, head) = int(said["ledger"]), said["releases"].partition(" ")
    seq, notes = int(seq), []
    lines = (folder / "releases.jsonl").read_bytes().splitlines()
    if ledger < last.get("ledger", 0) or said.get("alert", "").startswith("ledger"):
        notes.append(f"the ledger went back: {said.get('alert', '')} it is {ledger}, and was {last.get('ledger', 0)}")
    if seq < last.get("releases", 0):
        notes.append(f"the release file went back: line {seq}, and was {last['releases']}")
    if 0 < seq <= len(lines) and hashlib.sha256(re.fullmatch(rb'\{"entry":(\{[^{}]*\}),"sigs":.*\}', lines[seq - 1])[1]).hexdigest() != head:
        notes.append(f"it goes by another line {seq} than this repository's")
    memory.write_text(json.dumps({"ledger": max(ledger, last.get("ledger", 0)), "releases": max(seq, last.get("releases", 0))}))
    alert = f"audit: {said.get('audit')}" + (f" ({said['alert']})" if "alert" in said else "")
    if said.get("audit") not in ("ok", "pending") and recent(said.get("alert", "")):
        notes.append(alert)
    return not notes, "; ".join(notes) or f"ledger {ledger}, release line {seq}: nothing went back; {alert}"


def main():
    memory = option("--remember", "")
    repo = option("--repo", os.environ.get("GITHUB_REPOSITORY", ""))
    end = time.time() + 60 * float(option("--wait", "0"))
    folder = pathlib.Path(args[0] if args else ".")
    if not repo:
        sys.exit("--repo OWNER/NAME")
    while True:
        same, text = compare(repo, folder)
        if same or time.time() >= end:
            break
        time.sleep(30)
    print(text)
    if not same:
        print("Few days left: Tinfoil has not renewed its statement for this release. Is it the latest (gh release edit TAG --latest)? If it is, ask for one in "
              "Tinfoil's dashboard, under Containers. Otherwise deploy a release that releases.jsonl allows.")
    if memory:
        good, text = held(folder, pathlib.Path(memory))
        print(text)
        same = same and good
    sys.exit(0 if same else 1)


if __name__ == "__main__":
    main()
