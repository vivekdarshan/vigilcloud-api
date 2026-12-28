"""Finds the connector for a provider.

To add one, implement CloudConnector in app/connectors/<provider>/connector.py,
map its resource types in normalization.py, and add it here.
"""

from app.connectors.aws.connector import AwsConnector
from app.connectors.base import CloudConnector, ConnectorError

_CONNECTORS: dict[str, CloudConnector] = {c.provider: c for c in (AwsConnector(),)}


def get_connector(provider: str) -> CloudConnector:
    try:
        return _CONNECTORS[provider]
    except KeyError:
        raise ConnectorError(f"Scanning {provider} accounts isn't supported yet.") from None
