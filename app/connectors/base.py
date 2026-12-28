"""What every cloud connector provides.

A connector turns one provider's API into a Discovery: resources in a common
shape, plus a record of what could and couldn't be read. Nothing outside
app/connectors/<provider>/ should need to know how a provider works.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from app.scanning.progress import ProgressReporter
from app.scanning.types import Discovery


@dataclass(frozen=True)
class ScanTarget:
    """One account and how to reach it. Never holds a credential."""

    provider_account_id: str
    principal: str
    external_id: str | None
    config: dict[str, Any] = field(default_factory=dict)
    # None means every enabled region
    regions: list[str] | None = None
    # Appears in the customer's own access logs, so they can match our scans
    session_name: str = "vigil-scan"


class ConnectorError(Exception):
    """The scan can't continue. The message is shown to the customer."""


class ConnectionLost(ConnectorError):
    """The customer has to fix the connection before we can scan again."""


class CloudConnector(Protocol):
    provider: str

    def discover(
        self,
        target: ScanTarget,
        reporter: ProgressReporter,
        on_access: Callable[[], None],
    ) -> Discovery:
        """Read every supported resource.

        Calls on_access each time a session is opened, for the audit log.
        Raises ConnectionLost or ConnectorError with a message for the customer.
        """
        ...
