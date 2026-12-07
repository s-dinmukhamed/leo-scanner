"""Schema ingestion: OpenAPI/Swagger → typed EndpointMap + producer/consumer links.

Turns a machine-readable API contract into the *real* typed surface (with concrete,
in-scope example URLs the IDOR agent can probe) plus the producer→consumer
identifier flows an authz-replay/BOLA pass walks. GraphQL ingestion is a planned
follow-up; OpenAPI 3.x and Swagger 2.0 are supported today.
"""

from __future__ import annotations

from .ingester import (
    SchemaIngestError,
    build_links,
    ingest_document,
    ingest_text,
    load_document,
)
from .models import (
    GraphQLArg,
    GraphQLOperation,
    ParamLoc,
    ParsedEndpoint,
    ProducerConsumerLink,
    SchemaIngestResult,
    SchemaIngestStats,
    SchemaParam,
)

__all__ = [
    "SchemaIngestError",
    "SchemaIngestResult",
    "SchemaIngestStats",
    "SchemaParam",
    "ParsedEndpoint",
    "ParamLoc",
    "ProducerConsumerLink",
    "GraphQLOperation",
    "GraphQLArg",
    "build_links",
    "ingest_document",
    "ingest_text",
    "load_document",
]
