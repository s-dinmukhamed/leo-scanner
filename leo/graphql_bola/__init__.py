"""GraphQL BOLA replay engine — cross-principal object-authorization testing.

Consumes the typed operations + producer→consumer links from ``schema_ingest`` and
exercises GraphQL's real shape (``POST {"query": ...}``) across two principals to
find broken object-level authorization the GET-only access-control agent can't reach.
"""

from __future__ import annotations

from .engine import GraphQLBolaAgent
from .models import GraphQLBolaConfig, GraphQLBolaReport

__all__ = ["GraphQLBolaAgent", "GraphQLBolaConfig", "GraphQLBolaReport"]
