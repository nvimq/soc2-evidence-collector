"""Collector base class and registry."""

from __future__ import annotations

import abc
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from soc2_evidence.models import CheckItem, CheckStatus


class BaseCollector(abc.ABC):
    """Abstract base class for all evidence collectors."""

    collector_name: str = "base"

    @abc.abstractmethod
    def collect(self) -> List[CheckItem]:
        """Execute checks and return compliance evidence items."""
        raise NotImplementedError

    def make_item(
        self,
        check_id: str,
        title: str,
        framework_control: str,
        status: CheckStatus,
        observed_data: Dict[str, Any],
        remediation: str,
        reason: Optional[str] = None,
    ) -> CheckItem:
        """Helper to construct and populate a CheckItem."""
        item = CheckItem(
            id=check_id,
            title=title,
            framework_control=framework_control,
            status=status,
            observed_data=observed_data,
            timestamp=datetime.now(timezone.utc).isoformat(),
            remediation=remediation,
            reason=reason,
        )
        return item.populate_digest()
