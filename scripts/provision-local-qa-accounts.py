#!/usr/bin/env python3
"""Provision isolated QA users; never invoke this in staging or production."""

from __future__ import annotations

import os
from pathlib import Path

from backend.core.config import APP_ENV, MODE
from backend.qa.accounts import provision_local_qa_accounts


def main() -> None:
    if APP_ENV != "development" or MODE != "qa":
        raise SystemExit("Refusing account provisioning outside the local development QA profile")
    password = os.environ.get("SAM_ADMIN_PASSWORD", "")
    if len(password) < 16:
        raise SystemExit("SAM_ADMIN_PASSWORD must contain at least 16 characters")
    credentials_path = Path(
        os.environ.get("SAM_QA_CREDENTIALS_FILE", ".sam-local/role-credentials.json")
    )
    accounts = provision_local_qa_accounts(credentials_path, password)
    print(
        f"Provisioned {len(accounts)} local QA accounts; credentials saved with mode 0600 to {credentials_path}"
    )


if __name__ == "__main__":
    main()
