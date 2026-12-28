"""Tables in the intelligence schema. Phase 3: nothing uses them yet."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pgvector.sqlalchemy import Vector
from sqlalchemy.orm import Mapped, mapped_column

from app.core.orm import Base, db_now, new_id


class AiConversation(Base):
    """Private to one person: row-level security checks user_id too."""

    __tablename__ = "ai_conversations"
    __table_args__ = {"schema": "intelligence"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    user_id: Mapped[UUID]
    finding_id: Mapped[UUID | None]
    title: Mapped[str]
    created_at: Mapped[datetime] = db_now()
    updated_at: Mapped[datetime] = db_now()


class AiMessage(Base):
    __tablename__ = "ai_messages"
    __table_args__ = {"schema": "intelligence"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    conversation_id: Mapped[UUID]
    role: Mapped[str]
    content: Mapped[dict[str, Any]]
    model: Mapped[str | None]
    input_tokens: Mapped[int | None]
    output_tokens: Mapped[int | None]
    created_at: Mapped[datetime] = db_now()


class AiAnalysis(Base):
    __tablename__ = "ai_analysis"
    __table_args__ = {"schema": "intelligence"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    finding_id: Mapped[UUID]
    kind: Mapped[str]
    content: Mapped[dict[str, Any]]
    model: Mapped[str]
    prompt_version: Mapped[str]
    created_at: Mapped[datetime] = db_now()


class AiKnowledgeChunk(Base):
    """tenant_id is null for knowledge shared by every tenant."""

    __tablename__ = "ai_knowledge_chunks"
    __table_args__ = {"schema": "intelligence"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID | None]
    source: Mapped[str]
    title: Mapped[str]
    chunk_index: Mapped[int]
    content: Mapped[str]
    # "metadata" is reserved by SQLAlchemy
    details: Mapped[dict[str, Any]] = mapped_column("metadata")
    embedding_model: Mapped[str]
    embedding: Mapped[list[float]] = mapped_column(Vector(1024))
    created_at: Mapped[datetime] = db_now()
