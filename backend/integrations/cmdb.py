"""Provider contracts and explicitly-labelled CMDB sandbox/ServiceNow adapters."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Protocol
from urllib.parse import urlencode

from sqlalchemy.orm import Session

from backend.core.config import (
    APP_ENV,
    CMDB_CORRELATION_FIELD,
    CMDB_FIELD_MAPPING,
    CMDB_PROVIDER,
    CMDB_SERVER_TABLE,
    CMDB_WEBSITE_TABLE,
    INTEGRATION_TIMEOUT_SECONDS,
    SERVICENOW_BASE_URL,
    SERVICENOW_CMDB_WRITE_ENABLED,
    SERVICENOW_CMDB_WRITE_PASSWORD,
    SERVICENOW_CMDB_WRITE_USERNAME,
)
from backend.db.models import CMDBSandboxAsset
from backend.integrations.base import BasicAuth, IntegrationError, request_bytes, validate_base_url

FIELD_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,99}$")


class CMDBAdapter(Protocol):
    provider: str
    configured: bool
    sandbox: bool

    def check_connection(self) -> dict[str, str | bool]: ...

    def upsert_asset(
        self,
        *,
        asset: Mapping[str, object],
        correlation_id: str,
        external_id: str | None,
        external_table: str | None,
    ) -> str: ...


def _decode_result(payload: bytes) -> dict:
    try:
        decoded = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise IntegrationError("CMDB provider returned invalid JSON") from None
    if not isinstance(decoded, dict):
        raise IntegrationError("CMDB provider returned an invalid response")
    return decoded


class SandboxCMDBAdapter:
    """A database-backed test adapter; its results are never represented as live CMDB sync."""

    provider = "sandbox"
    sandbox = True
    configured = CMDB_PROVIDER == "sandbox" and APP_ENV != "production"

    def __init__(self, session: Session):
        self.session = session
        if CMDB_PROVIDER == "sandbox" and APP_ENV == "production":
            raise IntegrationError("The CMDB sandbox provider is disabled in production")

    def check_connection(self) -> dict[str, str | bool]:
        if not self.configured:
            raise IntegrationError("CMDB sandbox provider is not enabled in this environment")
        return {"ok": True, "provider": "SAM CMDB sandbox", "sandbox": True}

    def upsert_asset(
        self,
        *,
        asset: Mapping[str, object],
        correlation_id: str,
        external_id: str | None,
        external_table: str | None,
    ) -> str:
        if not self.configured:
            raise IntegrationError("CMDB sandbox provider is not enabled in this environment")
        key = external_id or f"sam-{asset.get('id', correlation_id)}"
        timestamp = str(asset.get("updated_at") or "")
        payload = json.dumps(
            {
                **dict(asset),
                "_sam_correlation_id": correlation_id,
                "_sandbox": True,
                "_table": external_table,
            },
            sort_keys=True,
        )
        record = self.session.get(CMDBSandboxAsset, key)
        if record is None:
            self.session.add(
                CMDBSandboxAsset(external_id=key, payload=payload, updated_at=timestamp)
            )
        else:
            record.payload = payload
            record.updated_at = timestamp
        self.session.flush()
        return key


class ServiceNowCMDBAdapter:
    """Bidirectional-capable ServiceNow Table API writer with correlation reconciliation."""

    provider = "servicenow"
    sandbox = False

    def __init__(
        self,
        *,
        base_url: str = SERVICENOW_BASE_URL,
        username: str = SERVICENOW_CMDB_WRITE_USERNAME,
        password: str = SERVICENOW_CMDB_WRITE_PASSWORD,
        write_enabled: bool = SERVICENOW_CMDB_WRITE_ENABLED,
        session: Session | None = None,
    ):
        self.base_url = base_url
        self.username = username
        self.password = password
        self.write_enabled = write_enabled
        self.session = session
        self.configured = bool(base_url and username and password and write_enabled)
        mapping_values = list(CMDB_FIELD_MAPPING.values()) + [CMDB_CORRELATION_FIELD]
        if any(not FIELD_PATTERN.fullmatch(name) for name in mapping_values):
            raise IntegrationError("CMDB field mappings must use letters, digits, and underscores")
        for table in (CMDB_SERVER_TABLE, CMDB_WEBSITE_TABLE):
            if table and not FIELD_PATTERN.fullmatch(table):
                raise IntegrationError("CMDB table names must use letters, digits, and underscores")

    def _url(self, table: str, query: str | None = None) -> str:
        if not FIELD_PATTERN.fullmatch(table):
            raise IntegrationError(
                "ServiceNow table names must use letters, digits, and underscores"
            )
        base = validate_base_url(self.base_url, "ServiceNow CMDB")
        suffix = f"/api/now/table/{table}"
        return f"{base}{suffix}?{query}" if query else f"{base}{suffix}"

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": BasicAuth(self.username, self.password).header(),
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _require_config(self) -> None:
        if not self.configured:
            raise IntegrationError("ServiceNow CMDB write access is not configured")

    def check_connection(self) -> dict[str, str | bool]:
        self._require_config()
        table = CMDB_SERVER_TABLE or CMDB_WEBSITE_TABLE
        if not table:
            raise IntegrationError("ServiceNow CMDB table mappings are not configured")
        query = urlencode({"sysparm_limit": "1", "sysparm_fields": "sys_id"})
        response = _decode_result(
            request_bytes(
                self._url(table, query),
                headers=self._headers(),
                timeout=INTEGRATION_TIMEOUT_SECONDS,
            )
        )
        if not isinstance(response.get("result"), list):
            raise IntegrationError("ServiceNow CMDB response did not contain a result list")
        return {"ok": True, "provider": "ServiceNow CMDB", "sandbox": False}

    def _find_by_correlation(self, table: str, correlation_id: str) -> str | None:
        query = urlencode(
            {
                "sysparm_limit": "1",
                "sysparm_fields": "sys_id",
                "sysparm_query": f"{CMDB_CORRELATION_FIELD}={correlation_id}",
            }
        )
        response = _decode_result(
            request_bytes(
                self._url(table, query),
                headers=self._headers(),
                timeout=INTEGRATION_TIMEOUT_SECONDS,
            )
        )
        rows = response.get("result")
        if not isinstance(rows, list) or len(rows) > 1:
            raise IntegrationError("ServiceNow CMDB returned an invalid correlation lookup")
        if not rows:
            return None
        result = rows[0]
        return str(result["sys_id"]) if isinstance(result, dict) and result.get("sys_id") else None

    def upsert_asset(
        self,
        *,
        asset: Mapping[str, object],
        correlation_id: str,
        external_id: str | None,
        external_table: str | None,
    ) -> str:
        self._require_config()
        kind = asset.get("kind")
        table = external_table or (CMDB_WEBSITE_TABLE if kind == "Website" else CMDB_SERVER_TABLE)
        if not table:
            raise IntegrationError("ServiceNow CMDB table mapping is missing for this asset type")
        if external_id is not None and not re.fullmatch(r"[a-fA-F0-9]{32}", external_id):
            raise IntegrationError("ServiceNow record references must be 32-character sys_ids")
        fields = {
            provider_field: asset[sam_field]
            for sam_field, provider_field in CMDB_FIELD_MAPPING.items()
            if sam_field in asset and asset[sam_field] is not None
        }
        fields[CMDB_CORRELATION_FIELD] = correlation_id
        if external_id:
            url = self._url(table + "/" + external_id)
            response = _decode_result(
                request_bytes(
                    url,
                    headers=self._headers(),
                    timeout=INTEGRATION_TIMEOUT_SECONDS,
                    method="PATCH",
                    data=json.dumps(fields, separators=(",", ":")).encode(),
                )
            )
            result = response.get("result")
            if isinstance(result, dict) and result.get("sys_id"):
                return str(result["sys_id"])
            return external_id

        # A retry after an ambiguous POST first reconciles the unique SAM correlation ID.
        existing = self._find_by_correlation(table, correlation_id)
        if existing:
            return existing
        response = _decode_result(
            request_bytes(
                self._url(table),
                headers=self._headers(),
                timeout=INTEGRATION_TIMEOUT_SECONDS,
                method="POST",
                data=json.dumps(fields, separators=(",", ":")).encode(),
            )
        )
        result = response.get("result")
        if not isinstance(result, dict) or not result.get("sys_id"):
            raise IntegrationError("ServiceNow CMDB did not confirm the created record")
        return str(result["sys_id"])


def get_cmdb_adapter(session: Session) -> CMDBAdapter:
    if CMDB_PROVIDER == "sandbox":
        return SandboxCMDBAdapter(session)
    if CMDB_PROVIDER == "servicenow":
        return ServiceNowCMDBAdapter(session=session)
    raise IntegrationError("No CMDB provider is configured")
