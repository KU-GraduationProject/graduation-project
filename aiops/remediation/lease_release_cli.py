"""Request operator review for a stuck Agent lease through the Controller."""
import argparse
import json
import os
import sys
import time

import httpx

from security.service_auth import SIGNATURE_HEADER, TIMESTAMP_HEADER
from security.signing import sign


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="Remediation Controller origin")
    subparsers = parser.add_subparsers(dest="command", required=True)
    for mode in ("preview", "request"):
        command = subparsers.add_parser(mode)
        command.add_argument("remediation_id")
        command.add_argument("target")
        if mode == "request":
            command.add_argument("snapshot_digest", help="Digest returned by the reviewed preview")
            command.add_argument("--reason", required=True)
    args = parser.parse_args()
    key = os.getenv("REMEDIATION_API_KEY")
    if not key:
        parser.error("REMEDIATION_API_KEY is required")
    payload = {"operation": args.command + "_lease_release", "remediation_id": args.remediation_id,
               "target": args.target}
    if args.command == "request":
        payload.update(snapshot_digest=args.snapshot_digest, reason=args.reason)
    body = json.dumps(payload, separators=(",", ":")).encode()
    timestamp = str(int(time.time()))
    headers = {TIMESTAMP_HEADER: timestamp, SIGNATURE_HEADER: sign(key, timestamp, body),
               "Content-Type": "application/json"}
    try:
        with httpx.Client(timeout=45, follow_redirects=False, trust_env=False) as client:
            response = client.post(f"{args.url.rstrip('/')}/lease-release/{args.command}",
                                   content=body, headers=headers)
        print(json.dumps(response.json(), indent=2, ensure_ascii=False))
    except (httpx.HTTPError, ValueError):
        print("Controller request failed or returned an invalid response", file=sys.stderr)
        return 1
    return 0 if response.is_success else 1


if __name__ == "__main__":
    sys.exit(main())
