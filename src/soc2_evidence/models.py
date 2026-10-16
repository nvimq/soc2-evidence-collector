"""Data models and serialization for SOC 2 evidence collection."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class CheckStatus(str, Enum):
    """Compliance check evaluation status."""
    PASS = "pass"
    FAIL = "fail"
    NOT_COLLECTABLE = "not_collectable"
    ERROR = "error"


def canonical_json_bytes(data: Any) -> bytes:
    """Return deterministic UTF-8 bytes for data structures.

    Keys are lexicographically sorted, separators are compact (',', ':'),
    floats/strings are consistently escaped, ensuring bit-for-bit reproducible hashes.
    """
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def canonical_json_str(data: Any) -> str:
    """Return deterministic JSON string."""
    return canonical_json_bytes(data).decode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Compute SHA-256 hexadecimal digest."""
    return hashlib.sha256(data).hexdigest()


class CheckItem(BaseModel):
    """An individual SOC 2 compliance check item."""
    id: str
    title: str
    framework_control: str = Field(description="SOC 2 Trust Services Criteria ID (e.g. CC6.1)")
    status: CheckStatus
    observed_data: Dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    remediation: str = Field(default="")
    reason: Optional[str] = Field(default=None)
    item_digest: Optional[str] = Field(
        default=None,
        description="SHA-256 digest of canonical check fields excluding item_digest",
    )

    def canonical_dict(self) -> Dict[str, Any]:
        """Return canonical dictionary representation for hashing."""
        return {
            "framework_control": self.framework_control,
            "id": self.id,
            "observed_data": self.observed_data,
            "reason": self.reason,
            "remediation": self.remediation,
            "status": self.status.value,
            "timestamp": self.timestamp,
            "title": self.title,
        }

    def compute_digest(self) -> str:
        """Compute SHA-256 digest of the canonical check item."""
        data_bytes = canonical_json_bytes(self.canonical_dict())
        return sha256_hex(data_bytes)

    def populate_digest(self) -> CheckItem:
        """Populate item_digest in-place and return self."""
        self.item_digest = self.compute_digest()
        return self


class BundleSignature(BaseModel):
    """Ed25519 digital signature of an evidence bundle."""
    algorithm: str = "Ed25519"
    public_key_fingerprint: str = Field(description="SHA-256 hex fingerprint of Ed25519 public key")
    signature_base64: str = Field(description="Base64 encoded signature over bundle_digest")
    signed_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class BundleSummary(BaseModel):
    """Summary counts of check items in a bundle."""
    total: int = 0
    passed: int = 0
    failed: int = 0
    not_collectable: int = 0
    error: int = 0

    @classmethod
    def from_items(cls, items: List[CheckItem]) -> BundleSummary:
        """Compute summary statistics from a list of check items."""
        total = len(items)
        passed = sum(1 for item in items if item.status == CheckStatus.PASS)
        failed = sum(1 for item in items if item.status == CheckStatus.FAIL)
        not_collectable = sum(1 for item in items if item.status == CheckStatus.NOT_COLLECTABLE)
        error = sum(1 for item in items if item.status == CheckStatus.ERROR)
        return cls(
            total=total,
            passed=passed,
            failed=failed,
            not_collectable=not_collectable,
            error=error,
        )


class EvidenceBundle(BaseModel):
    """Self-contained, verifiable SOC 2 evidence bundle."""
    bundle_id: str
    collected_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    collector_version: str = "0.1.0"
    environment: Dict[str, Any] = Field(default_factory=dict)
    items: List[CheckItem] = Field(default_factory=list)
    summary: BundleSummary = Field(default_factory=BundleSummary)
    bundle_digest: Optional[str] = Field(
        default=None,
        description="SHA-256 digest of canonical item digests and metadata",
    )
    signature: Optional[BundleSignature] = Field(default=None)

    def compute_bundle_digest(self) -> str:
        """Compute SHA-256 digest over the canonical list of items and core metadata."""
        canonical_payload = {
            "bundle_id": self.bundle_id,
            "collected_at": self.collected_at,
            "collector_version": self.collector_version,
            "environment": self.environment,
            "items": [item.item_digest or item.compute_digest() for item in self.items],
            "summary": self.summary.model_dump(),
        }
        return sha256_hex(canonical_json_bytes(canonical_payload))

    def finalize(self) -> EvidenceBundle:
        """Ensure all items have digests, recalculate summary and bundle digest."""
        for item in self.items:
            item.populate_digest()
        self.summary = BundleSummary.from_items(self.items)
        self.bundle_digest = self.compute_bundle_digest()
        return self

    def to_canonical_json(self, indent: Optional[int] = 2) -> str:
        """Serialize bundle to formatted JSON."""
        return json.dumps(
            self.model_dump(mode="json"),
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
        )

    def verify_digests(self) -> tuple[bool, Optional[str]]:
        """Verify that all item digests and the bundle digest are untampered."""
        if not self.bundle_digest:
            return False, "Bundle is missing bundle_digest"

        # Verify each item
        for i, item in enumerate(self.items):
            expected = item.compute_digest()
            if item.item_digest != expected:
                return False, (
                    f"Item at index {i} ('{item.id}') digest mismatch: "
                    f"recorded={item.item_digest}, computed={expected}"
                )

        expected_bundle_digest = self.compute_bundle_digest()
        if self.bundle_digest != expected_bundle_digest:
            return False, (
                f"Bundle digest mismatch: recorded={self.bundle_digest}, "
                f"computed={expected_bundle_digest}"
            )

        return True, None
