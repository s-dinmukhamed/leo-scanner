"""Models for the schema-ingest engine (OpenAPI/Swagger → typed surface).

Where the crawler *discovers* a surface by walking links, schema-ingest *declares*
it from a machine-readable contract. That contract carries two things a crawl
can't: precise parameter **types** (so we substitute a real id, not a guess) and
**producer→consumer** relationships (an endpoint that returns an ``orderId`` and
another that consumes ``/orders/{orderId}``) — the exact pairing BOLA needs to
replay account A's object reference against account B.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field

from ..discovery.models import EndpointMap


class ParamLoc(str, Enum):
    """Where a declared parameter lives in the request."""

    PATH = "path"
    QUERY = "query"
    BODY = "body"
    HEADER = "header"
    COOKIE = "cookie"


class SchemaParam(BaseModel):
    """One typed parameter declared by the schema."""

    name: str
    location: ParamLoc
    type: str = "string"           # integer / number / string / boolean / array / object
    format: Optional[str] = None   # e.g. uuid / int64 / date-time
    required: bool = False
    #: A value declared by the contract. Provenance distinguishes examples/defaults/
    #: enum values from synthetic values and does not imply a live observed identifier.
    example: Any = None
    example_source: str = "unknown"


class ParsedEndpoint(BaseModel):
    """One operation lifted from the schema, before projection to an ``Endpoint``."""

    method: str
    #: Raw spec path template, e.g. ``/users/{userId}`` (basePath already applied).
    path: str
    params: list[SchemaParam] = Field(default_factory=list)
    #: Response field names that look like object identifiers (``id``, ``orderId``…),
    #: i.e. the identifiers this operation *produces*.
    produces: list[str] = Field(default_factory=list)
    summary: str = ""
    operation_id: Optional[str] = None
    request_content: dict[str, Any] = Field(default_factory=dict)
    responses: dict[str, Any] = Field(default_factory=dict)
    security_requirements: list[dict[str, Any]] = Field(default_factory=list)
    server_variants: list[dict[str, Any]] = Field(default_factory=list)
    gaps: list[dict[str, Any]] = Field(default_factory=list)


class ProducerConsumerLink(BaseModel):
    """A producer→consumer identifier flow — the seed for an authz replay.

    ``producer`` returns ``identifier``; ``consumer`` accepts it (in its path or
    query). Feeding a value account A's producer returns into account B's consumer
    is the canonical BOLA/IDOR probe.
    """

    identifier: str
    producer: str            # "METHOD /collection"
    consumer: str            # "METHOD /collection/{id}"
    via: ParamLoc            # where the consumer takes the identifier
    param: str               # the consumer's parameter name
    reason: str              # "resource-path match" | "field-name match"


class GraphQLArg(BaseModel):
    """One argument of a GraphQL query/mutation field."""

    name: str
    type: str                      # rendered, e.g. "ID!" / "[Int]" / "String"
    required: bool = False
    id_like: bool = False          # name looks like an object id, or type is ID
    input_fields: list["GraphQLArg"] = Field(default_factory=list)
    enum_values: list[str] = Field(default_factory=list)
    type_kind: str = "unknown"


class GraphQLOperation(BaseModel):
    """A GraphQL root field (query or mutation) lifted from a schema.

    GraphQL has no per-object URL — every call is ``POST /graphql`` — so the
    testable unit is the *operation*: its id-taking arguments are the BOLA/IDOR
    surface, and ``document`` is a ready-to-send query with a sample id substituted.
    """

    name: str
    kind: str                      # "query" | "mutation"
    args: list[GraphQLArg] = Field(default_factory=list)
    return_type: str = ""          # named return type, e.g. "Order"
    returns_id_fields: list[str] = Field(default_factory=list)
    #: A minimal, ready-to-POST GraphQL document with a sample id in id-like args.
    document: str = ""


class SchemaIngestStats(BaseModel):
    """Coverage of one ingest run."""

    spec_format: str = "unknown"   # openapi3 / swagger2 / graphql
    paths: int = 0
    operations: int = 0
    endpoints: int = 0
    links: int = 0
    graphql_operations: int = 0
    gaps: int = 0


class SchemaGap(BaseModel):
    """A schema construct deliberately retained as unsupported coverage."""

    source: str
    feature: str
    reason: str
    path: str = ""
    reference: Optional[str] = None


class SchemaIngestResult(BaseModel):
    """The full result of ingesting one schema document."""

    job_id: str
    target: str
    endpoint_map: EndpointMap
    links: list[ProducerConsumerLink] = Field(default_factory=list)
    graphql_operations: list[GraphQLOperation] = Field(default_factory=list)
    stats: SchemaIngestStats = Field(default_factory=SchemaIngestStats)
    gaps: list[SchemaGap] = Field(default_factory=list)

    def endpoints_detail(self) -> list[dict[str, Any]]:
        """The surface-merge shape (same as katana's ``raw['endpoints_detail']``)."""
        out: list[dict[str, Any]] = []
        for e in self.endpoint_map.endpoints:
            out.append(
                {
                    "method": e.method,
                    "template": e.path_template,
                    "example": e.examples[0] if e.examples else None,
                    "params": [p.name for p in e.params],
                    "parameter_details": [
                        p.model_dump(mode="json") for p in e.params
                    ],
                    "source": "openapi",
                    "route_type": "declared",
                    "original_url": next((o.original_url for o in e.observations if o.source == "openapi"), e.path_template),
                    "resolved_url": next((o.resolved_url for o in e.observations if o.source == "openapi"), e.examples[0] if e.examples else None),
                    "evidence_ref": next((o.evidence_ref for o in e.observations if o.source == "openapi"), None),
                    "contracts": [contract.model_dump(mode="json") for contract in e.contracts],
                }
            )
        return out
