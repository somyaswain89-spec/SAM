#!/usr/bin/env python3
"""Explicit operator command for staging test accounts; never run as app startup."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from backend.core.config import APP_ENV, MODE
from backend.qa.staging_accounts import provision_staging_accounts


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--confirm-staging", action="store_true")
    parser.add_argument("--credentials-file", required=True, type=Path)
    parser.add_argument("--rotate-existing", action="store_true")
    parser.add_argument("--owner-asset", action="append", default=[])
    args = parser.parse_args()
    if APP_ENV != "production" or MODE != "staging" or not args.confirm_staging:
        raise SystemExit(
            "Refusing provisioning unless APP_ENV=production, SAM_MODE=staging, "
            "and --confirm-staging are provided"
        )
    if os.getenv("LOAD_SAMPLE_DATA", "false").lower() in {"1", "true", "yes"}:
        raise SystemExit("Refusing staging account setup while sample data loading is enabled")
    accounts = provision_staging_accounts(
        args.credentials_file,
        rotate_existing=args.rotate_existing,
        owner_asset_ids=tuple(args.owner_asset),
    )
    print(f"Provisioned {len(accounts)} staging role accounts.")
    print(
        f"Restricted credential file: {args.credentials_file} (mode 0600). Keep it out of logs and Git."
    )


if __name__ == "__main__":
    main()
