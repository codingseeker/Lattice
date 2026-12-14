"""Strict Pydantic models for Lattice's versioned input contract."""

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints

MAX_OBJECTS = 100_000
MAX_RELATIONSHIPS = 100_000
MAX_METADATA_ENTRIES = 64
MAX_METADATA_KEY_LENGTH = 128
MAX_METADATA_STRING_LENGTH = 2_048
MAX_OBJECT_NAME_LENGTH = 1_024
MAX_PROVENANCE_SOURCE_LENGTH = 2_048


def _validate_identifier_whitespace(value: str) -> str:
    if value != value.strip():
        raise ValueError("identifier must not have leading or trailing whitespace")
    _validate_unicode_scalar_text(value)
    return value


def _validate_unicode_scalar_text(value: str) -> str:
    if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
        raise ValueError("text must contain valid Unicode scalar values")
    return value


Identifier = Annotated[
    str,
    AfterValidator(_validate_identifier_whitespace),
    StringConstraints(
        strict=True,
        strip_whitespace=False,
        min_length=1,
        max_length=256,
        pattern=r"^[^\x00-\x1f\x7f]+$",
    ),
]


class ObjectType(StrEnum):
    """Object categories represented by the input contract."""

    USER = "user"
    GROUP = "group"
    COMPUTER = "computer"
    DOMAIN = "domain"
    OU = "ou"
    GPO = "gpo"


class TrustDirection(StrEnum):
    """Observed domain trust direction reported in source exports."""

    INBOUND = "inbound"
    OUTBOUND = "outbound"
    BIDIRECTIONAL = "bidirectional"
    DISABLED = "disabled"


class TrustType(StrEnum):
    """Observed Active Directory trust type reported in source exports."""

    PARENT_CHILD = "parent_child"
    CROSS_LINK = "cross_link"
    FOREST = "forest"
    EXTERNAL = "external"
    TREE_ROOT = "tree_root"
    MIT = "mit"
    UNKNOWN = "unknown"


class RelationshipType(StrEnum):
    """Observed membership, scope, trust, computer access/session, and ACE records."""

    MEMBER_OF = "member_of"
    PRIMARY_GROUP = "primary_group"
    CONTAINS = "contains"
    GPO_LINK = "gpo_link"
    DOMAIN_TRUST = "domain_trust"
    GENERIC_ALL = "generic_all"
    GENERIC_WRITE = "generic_write"
    WRITE_DACL = "write_dacl"
    WRITE_OWNER = "write_owner"
    FORCE_CHANGE_PASSWORD = "force_change_password"  # noqa: S105
    ALL_EXTENDED_RIGHTS = "all_extended_rights"
    DCSYNC_GET_CHANGES = "dcsync_get_changes"
    DCSYNC_GET_CHANGES_ALL = "dcsync_get_changes_all"
    ADMIN_TO = "admin_to"
    CAN_RDP = "can_rdp"
    CAN_DCOM = "can_dcom"
    CAN_PS_REMOTE = "can_ps_remote"
    HAS_SESSION = "has_session"
    ALLOWED_TO_DELEGATE = "allowed_to_delegate"
    ALLOWED_TO_ACT = "allowed_to_act"


MetadataKey = Annotated[
    str,
    AfterValidator(_validate_unicode_scalar_text),
    StringConstraints(strict=True, min_length=1, max_length=MAX_METADATA_KEY_LENGTH),
]
MetadataText = Annotated[
    str,
    AfterValidator(_validate_unicode_scalar_text),
    StringConstraints(strict=True, max_length=MAX_METADATA_STRING_LENGTH),
]
MetadataNumber = Annotated[float, Field(strict=True, allow_inf_nan=False)]
MetadataValue = MetadataText | int | MetadataNumber | bool | None


class StrictModel(BaseModel):
    model_config = ConfigDict(
        strict=True,
        extra="forbid",
        revalidate_instances="always",
    )


class DirectoryObject(StrictModel):
    id: Identifier
    type: ObjectType = Field(strict=False)
    name: (
        Annotated[
            str,
            AfterValidator(_validate_unicode_scalar_text),
            StringConstraints(strict=True, max_length=MAX_OBJECT_NAME_LENGTH),
        ]
        | None
    ) = None
    unconstrained_delegation: bool | None = None
    blocks_inheritance: bool | None = None


class Provenance(StrictModel):
    source_record_id: Identifier | None = None
    source: (
        Annotated[
            str,
            AfterValidator(_validate_unicode_scalar_text),
            StringConstraints(strict=True, max_length=MAX_PROVENANCE_SOURCE_LENGTH),
        ]
        | None
    ) = None


class Relationship(StrictModel):
    id: Identifier
    source_id: Identifier
    target_id: Identifier
    type: RelationshipType = Field(strict=False)
    provenance: Provenance | None = None
    enforced: bool | None = None
    trust_direction: TrustDirection | None = Field(default=None, strict=False)
    trust_type: TrustType | None = Field(default=None, strict=False)
    sid_filtering_enabled: bool | None = None


class DirectoryDataset(StrictModel):
    schema_version: Literal["1.0"]
    metadata: dict[MetadataKey, MetadataValue] = Field(
        default_factory=dict, max_length=MAX_METADATA_ENTRIES
    )
    objects: list[DirectoryObject] = Field(max_length=MAX_OBJECTS)
    relationships: list[Relationship] = Field(max_length=MAX_RELATIONSHIPS)
