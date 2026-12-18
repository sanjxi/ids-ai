"""Generate local setup credentials interactively. No files are modified."""

import json
import sys
from hashlib import sha256
from secrets import token_urlsafe


def main():
    if not sys.stdout.isatty():
        raise SystemExit("Use an interactive terminal to avoid writing client keys into logs.")
    records = {}
    for role in ("analyst", "admin"):
        key = token_urlsafe(32)
        print(f"Private {role} key  {key}")
        records[role] = {"role": role, "sha256": sha256(key.encode()).hexdigest()}
    print("Store the keys privately. Put only the following line in backend/.env")
    print(f"API_KEYS='{json.dumps(records, separators=(',', ':'))}'")


if __name__ == "__main__":
    main()
