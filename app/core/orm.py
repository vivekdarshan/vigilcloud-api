"""What every mapped table shares.

The SQL migrations in vigilcloud-database own the schema. The models only map
it, and a test checks that the two match.
"""

from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import ARRAY, DateTime, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, mapped_column


class Base(DeclarativeBase):
    type_annotation_map = {
        str: Text,
        datetime: DateTime(timezone=True),
        list[str]: ARRAY(Text),
        dict[str, Any]: JSONB,
        dict[str, Any] | None: JSONB,
        list[dict[str, Any]]: JSONB,
    }


def new_id():
    return mapped_column(primary_key=True, default=uuid4)


def db_now():
    """Set by the database."""
    return mapped_column(server_default=func.now())
