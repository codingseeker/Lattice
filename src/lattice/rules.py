"""Versioned, evidence-based rules for the currently modeled AD transitions."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass

from lattice.models import DirectoryDataset, DirectoryObject


@dataclass(frozen=True, slots=True)
class SecurityRule:
    rule_id: str
    version: str
    title: str
    source_types: tuple[str, ...]
    target_type: str
    relationship_type: str
    direction: str
    required_evidence: tuple[str, ...]
    target_rids: tuple[int, ...]
    prerequisites: tuple[str, ...]
    limitations: tuple[str, ...]
    security_implication: str
    reference: str


@dataclass(frozen=True, slots=True)
class RuleEvidence:
    rule: SecurityRule
    relationship_ids: tuple[str, ...]
    source_id: str
    target_id: str
    privilege_group: str

    @property
    def relationship_id(self) -> str:
        """Return the final transition's ID for backwards-compatible direct evidence."""
        return self.relationship_ids[-1]


@dataclass(frozen=True, slots=True)
class PermissionEvidence:
    rule: SecurityRule
    relationship_id: str
    source_id: str
    target_id: str
    additional_relationship_ids: tuple[str, ...] = ()

    @property
    def relationship_ids(self) -> tuple[str, ...]:
        return (self.relationship_id, *self.additional_relationship_ids)


@dataclass(frozen=True, slots=True)
class PropertyEvidence:
    rule: SecurityRule
    object_id: str
    property_name: str


@dataclass(frozen=True, slots=True)
class GpoLinkEvidence:
    rule: SecurityRule
    relationship_id: str
    source_id: str
    target_id: str
    target_type: str
    enforced: bool | None
    blocks_inheritance: bool | None
    privileged_object_ids: tuple[str, ...]
    containment_relationship_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DomainTrustEvidence:
    rule: SecurityRule
    relationship_id: str
    source_id: str
    target_id: str
    trust_direction: str | None
    trust_type: str | None
    sid_filtering_enabled: bool | None


@dataclass(frozen=True, slots=True)
class UnmodeledObservation:
    """Observed relationship evidence outside every implemented rule's scope.

    These records are retained and reported explicitly so that a missing rule
    finding is never mistaken for a clean result.
    """

    relationship_id: str
    relationship_type: str
    source_id: str
    target_id: str
    reason: str


class RuleEvaluationError(ValueError):
    """Raised when bounded rule evaluation cannot finish completely."""


PRIVILEGED_MEMBERSHIP_RULE = SecurityRule(
    rule_id="LATTICE-AD-MEMBERSHIP-PRIV-001",
    version="1.0",
    title="Direct or nested membership in a well-known privileged domain group",
    source_types=("user", "group", "computer"),
    target_type="group",
    relationship_type="member_of",
    direction="member -> group",
    required_evidence=(
        "A validated direct member_of relationship with its relationship ID.",
        "The target is typed as a group and has a recognized domain SID/RID.",
    ),
    target_rids=(512, 518, 519),
    prerequisites=(
        "Each member_of record represents a current, direct membership at collection time.",
        "The target SID maps to the corresponding well-known group in the assessed domain.",
        "The account is enabled and can obtain a relevant security token.",
    ),
    limitations=(
        "This rule evaluates member_of edges only; primary-group membership is evaluated "
        "separately by LATTICE-AD-PRIMARY-GROUP-PRIV-001, and dynamic token construction is not "
        "evaluated.",
        "Nested memberships are followed only through observed member_of records, with a "
        "bounded depth; unresolved or missing group records remain unknown.",
        "Collection freshness, domain scope, account state, and effective token contents "
        "are unverified.",
        "This is a potential privilege attribution, not a validated exploitation path.",
    ),
    security_implication=(
        "Potential administrative group membership if the observed record is current and "
        "the account obtains an applicable security token."
    ),
    reference="https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers",
)

PRIMARY_GROUP_PRIVILEGED_RULE = SecurityRule(
    rule_id="LATTICE-AD-PRIMARY-GROUP-PRIV-001",
    version="1.0",
    title="Primary-group membership in a well-known privileged domain group",
    source_types=("user", "computer"),
    target_type="group",
    relationship_type="primary_group",
    direction="account -primary_group-> [member_of* ->] group",
    required_evidence=(
        "A validated primary_group relationship from a user or computer account with its "
        "relationship ID.",
        "The primary group (directly or via nested member_of records) is typed as a group and "
        "has a recognized privileged domain SID/RID.",
    ),
    target_rids=(512, 518, 519),
    prerequisites=(
        "The primary_group record (for example SharpHound PrimaryGroupSID) reflects the "
        "account's primaryGroupID at collection time.",
        "Any nested member_of edges from the primary group represent current memberships.",
        "The target SID maps to the corresponding well-known group in the assessed domain.",
        "The account is enabled and can obtain an effective security token containing the group.",
    ),
    limitations=(
        "Primary-group membership alone does not prove effective token construction, account "
        "enablement, or exploitability.",
        "Dynamic token construction, SID history, token filtering, ADCS, Group Policy, and "
        "trust transitions are not evaluated.",
        "Nested memberships from the primary group are followed only through observed member_of "
        "records, with a bounded depth; missing group records remain unknown.",
    ),
    security_implication=(
        "Potential administrative group membership via primary-group assignment if the record "
        "is current and the account obtains an applicable security token."
    ),
    reference="https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers",
)

UNCONSTRAINED_DELEGATION_RULE = SecurityRule(
    rule_id="LATTICE-AD-DELEGATION-UNCONSTRAINED-001",
    version="1.0",
    title="Observed account configured for unconstrained delegation",
    source_types=("user", "computer"),
    target_type="same object",
    relationship_type="unconstrained_delegation",
    direction="account property assertion",
    required_evidence=(
        "A typed unconstrained_delegation=true property imported from a SharpHound record.",
        "The property is attached to a user or computer object identifier.",
    ),
    target_rids=(),
    prerequisites=(
        "The collection property reflects the current userAccountControl delegation flag.",
        "The account is enabled, has relevant service activity, and is in assessment scope.",
    ),
    limitations=(
        "The offline collection does not verify current directory state or account use.",
        "This finding does not establish ticket capture, credential exposure, or an attack path.",
    ),
    security_implication=(
        "Unconstrained delegation can expose delegated authentication material when the account "
        "is used; validate necessity and protections before assigning impact."
    ),
    reference="https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol",
)

GPO_LINK_SCOPE_RULE = SecurityRule(
    rule_id="LATTICE-AD-GPO-LINK-SCOPE-001",
    version="1.0",
    title="Observed GPO link targeting a domain or privileged OU",
    source_types=("gpo",),
    target_type="ou or domain",
    relationship_type="gpo_link",
    direction="gpo -> ou or domain (containing privileged objects)",
    required_evidence=(
        "A validated gpo_link relationship from a GPO object to a domain or OU object.",
        "Either the target is a domain object, or bounded contains chains from the target OU "
        "include at least one recognized privileged group, privileged-group member, or "
        "unconstrained-delegation principal.",
    ),
    target_rids=(512, 518, 519),
    prerequisites=(
        "The linked GPO object and target link order remain current in Active Directory.",
        "Any effective Group Policy application requires matching security filtering, WMI "
        "filtering, link enabled status, and GP inheritance/enforcement evaluation.",
    ),
    limitations=(
        "GPO link presence does not prove effective GPO application, WMI filter match, security "
        "filtering applicability, GPO permission abuseability, or exploitability.",
        "Group Policy settings contents, GPO DACLs, WMI filters, RSOP precedence, ADCS, and "
        "effective token construction are not evaluated.",
        "OU containment depth is bounded to 16 hops; unexported ChildObjects or external "
        "containers leave scope coverage incomplete.",
    ),
    security_implication=(
        "Administrative/structural scope lead indicating the GPO is linked above a domain "
        "boundary or privileged identities; verify authoritative GPO ACLs, link state, and RSOP."
    ),
    reference="https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpod/",
)

DOMAIN_TRUST_RULE = SecurityRule(
    rule_id="LATTICE-AD-DOMAIN-TRUST-001",
    version="1.0",
    title="Observed cross-domain trust relationship",
    source_types=("domain",),
    target_type="domain",
    relationship_type="domain_trust",
    direction="source domain -> target domain",
    required_evidence=(
        "A validated domain_trust relationship between two distinct domain objects.",
        "Optional trust_direction, trust_type, and sid_filtering_enabled flags are retained "
        "verbatim when present and marked uncertain when absent.",
    ),
    target_rids=(),
    prerequisites=(
        "The trust relationship and reported attributes reflect current directory state.",
        "Cross-domain exposure depends on trust direction, transitivity, SID filtering/quarantine, "
        "selective authentication, and account protections not verified offline.",
    ),
    limitations=(
        "Observed domain trust metadata does not prove cross-domain authentication reach, SID "
        "history injection, TGT delegation, or exploitability.",
        "When trust_direction, trust_type, or sid_filtering_enabled is absent from the import, "
        "its state remains unknown and must not be assumed safe or unsafe.",
        "Trust transitivity, selective authentication, and live AD forest configuration are "
        "unmodeled.",
    ),
    security_implication=(
        "Cross-domain trust boundary recorded for structural review; validate trust attributes, "
        "SID filtering, and selective authentication in the authoritative directory."
    ),
    reference="https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/c0d2666d-38f5-43a5-9da9-59260292f6c1",
)

MEMBERSHIP_PATH_REVIEW_RULE = SecurityRule(
    rule_id="LATTICE-REVIEW-MEMBERSHIP-PATH-001",
    version="1.0",
    title="Membership path requires context review",
    source_types=("user", "group", "computer"),
    target_type="group",
    relationship_type="member_of",
    direction="member -> group",
    required_evidence=("A non-empty, validated path containing only member_of records.",),
    target_rids=(),
    prerequisites=(
        "The relationships represent current membership and the target's entitlements are "
        "relevant to the source.",
    ),
    limitations=(
        "This rule creates a context-review lead only; it does not establish effective access "
        "or a security transition.",
    ),
    security_implication="Review the path only if current target access is security relevant.",
    reference="https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers",
)

GENERIC_ALL_RULE = SecurityRule(
    rule_id="LATTICE-AD-ACL-GENERIC-ALL-001",
    version="1.0",
    title="Observed GenericAll permission requires access review",
    source_types=("user", "group", "computer", "domain"),
    target_type="any supported object",
    relationship_type="generic_all",
    direction="principal -> object with the observed ACE",
    required_evidence=(
        "A validated SharpHound ACE mapped to a generic_all relationship.",
        "The relationship record ID and principal/object endpoints are present.",
    ),
    target_rids=(),
    prerequisites=(
        "The ACE is current, applicable to the target object, and grants rather than denies "
        "access.",
        "The principal's effective token includes the ACE trustee and the ACE applies after the "
        "directory access check.",
    ),
    limitations=(
        "The imported record does not independently verify allow/deny semantics, object-specific "
        "restrictions, inheritance applicability, deny ACE interaction, or effective token state.",
        "The finding identifies an observed right for review, not confirmed access or an attack "
        "path.",
    ),
    security_implication=(
        "If applicable as an allow ACE, GenericAll represents broad control rights over the "
        "target object; the supplied record alone does not establish effective access."
    ),
    reference="https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/990fb975-ab31-4bc1-8b75-5da132cd4584",
)

GENERIC_WRITE_RULE = SecurityRule(
    rule_id="LATTICE-AD-ACL-GENERIC-WRITE-001",
    version="1.0",
    title="Observed GenericWrite permission requires access review",
    source_types=("user", "group", "computer", "domain"),
    target_type="any supported object",
    relationship_type="generic_write",
    direction="principal -> object with the observed ACE",
    required_evidence=(
        "A validated SharpHound GenericWrite ACE mapped to a typed relationship.",
        "The relationship record ID and principal/object endpoints are present.",
    ),
    target_rids=(),
    prerequisites=(
        "The ACE is current, applicable to the target object, and grants rather than denies "
        "property-write or validated-write rights.",
        "The principal's effective token includes the ACE trustee and the access check permits "
        "the specific property or validated write in question.",
    ),
    limitations=(
        "The imported record does not independently verify allow/deny semantics, object-specific "
        "scope, property restrictions, inheritance, deny ACE interaction, or effective token "
        "state.",
        "A GenericWrite record does not identify which consequential attribute, if any, is "
        "writable in the assessed context.",
    ),
    security_implication=(
        "If applicable, GenericWrite represents write-property and validated-write rights on the "
        "target object; the specific writable attributes and effective access are not established "
        "by this record."
    ),
    reference="https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/990fb975-ab31-4bc1-8b75-5da132cd4584",
)

FORCE_CHANGE_PASSWORD_RULE = SecurityRule(
    rule_id="LATTICE-AD-ACL-FORCE-CHANGE-PASSWORD-001",
    version="1.0",
    title="Observed password-reset right requires access review",
    source_types=("user", "group", "computer", "domain"),
    target_type="user or computer",
    relationship_type="force_change_password",
    direction="principal -> user or computer object with the observed ACE",
    required_evidence=(
        "A validated SharpHound ForceChangePassword ACE mapped to a typed relationship.",
        "The relationship's target is modeled as a user or computer account object.",
    ),
    target_rids=(),
    prerequisites=(
        "The ACE is current, applicable to this user object, and grants rather than denies the "
        "User-Force-Change-Password control access right.",
        "The principal's effective token includes the ACE trustee and the directory access check "
        "permits the password reset.",
    ),
    limitations=(
        "The imported record does not independently verify allow/deny semantics, control-right "
        "GUID scope, inheritance applicability, deny ACE interaction, or effective token state.",
        "A reviewed ACE is not proof that a password reset can be performed in the live domain.",
    ),
    security_implication=(
        "If applicable as an allow ACE, this control access right permits resetting the target "
        "account's password; the imported record alone does not establish effective access."
    ),
    reference="https://learn.microsoft.com/en-us/windows/desktop/ADSchema/r-user-force-change-password",
)

WRITE_DACL_RULE = SecurityRule(
    rule_id="LATTICE-AD-ACL-WRITE-DACL-001",
    version="1.0",
    title="Observed WriteDacl permission requires access review",
    source_types=("user", "group", "computer", "domain"),
    target_type="any supported object",
    relationship_type="write_dacl",
    direction="principal -> object with the observed ACE",
    required_evidence=(
        "A validated SharpHound WriteDacl ACE mapped to a typed relationship.",
        "The relationship record ID and principal/object endpoints are present.",
    ),
    target_rids=(),
    prerequisites=(
        "The ACE is current, applicable to the target object, and grants rather than denies "
        "permission to modify its DACL.",
        "The principal's effective token includes the ACE trustee and the directory access check "
        "permits the DACL modification.",
    ),
    limitations=(
        "The imported record does not independently verify allow/deny semantics, object-specific "
        "scope, inheritance, deny ACE interaction, or effective token state.",
        "Potential ability to modify a DACL does not establish that additional rights were or "
        "can be granted in the assessed environment.",
    ),
    security_implication=(
        "If effective, WriteDacl permits changing the target object's DACL and may enable further "
        "delegation; the imported ACE alone does not establish effective access."
    ),
    reference="https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/990fb975-ab31-4bc1-8b75-5da132cd4584",
)

WRITE_OWNER_RULE = SecurityRule(
    rule_id="LATTICE-AD-ACL-WRITE-OWNER-001",
    version="1.0",
    title="Observed WriteOwner permission requires access review",
    source_types=("user", "group", "computer", "domain"),
    target_type="any supported object",
    relationship_type="write_owner",
    direction="principal -> object with the observed ACE",
    required_evidence=(
        "A validated SharpHound WriteOwner ACE mapped to a typed relationship.",
        "The relationship record ID and principal/object endpoints are present.",
    ),
    target_rids=(),
    prerequisites=(
        "The ACE is current, applicable to the target object, and grants rather than denies "
        "permission to change its owner.",
        "The principal's effective token includes the ACE trustee and the directory access check "
        "permits the ownership change.",
    ),
    limitations=(
        "The imported record does not independently verify allow/deny semantics, inheritance, "
        "deny ACE interaction, or effective token state.",
        "The record does not establish which owner change would be permitted or whether the "
        "resulting ownership grants consequential access in this context.",
    ),
    security_implication=(
        "If effective, WriteOwner permits changing the target object's owner; ownership may "
        "provide additional control, but the imported ACE alone does not establish effective "
        "access or a resulting DACL change."
    ),
    reference="https://learn.microsoft.com/en-us/windows/win32/secauthz/owner-of-a-new-object",
)

ALL_EXTENDED_RIGHTS_RULE = SecurityRule(
    rule_id="LATTICE-AD-ACL-ALL-EXTENDED-RIGHTS-001",
    version="1.0",
    title="Observed AllExtendedRights permission requires access review",
    source_types=("user", "group", "computer", "domain"),
    target_type="any supported object",
    relationship_type="all_extended_rights",
    direction="principal -> object with the observed ACE",
    required_evidence=(
        "A validated SharpHound AllExtendedRights ACE mapped to a typed relationship.",
        "The relationship record ID and principal/object endpoints are present.",
    ),
    target_rids=(),
    prerequisites=(
        "The ACE is current, applies to the target object, and grants rather than denies the "
        "relevant control access right.",
        "The principal's effective token includes the trustee and the directory access check "
        "permits the specific extended right.",
    ),
    limitations=(
        "The imported record does not identify the specific extended right, verify allow/deny "
        "semantics or inheritance, or evaluate an effective token.",
        "An AllExtendedRights record does not establish that any particular consequential "
        "control access right is effective on the target.",
    ),
    security_implication=(
        "If applicable, AllExtendedRights can grant control access rights on the target; the "
        "imported record does not identify which rights are effective."
    ),
    reference="https://learn.microsoft.com/en-us/windows/win32/adschema/control-access-rights",
)

DCSYNC_RULE = SecurityRule(
    rule_id="LATTICE-AD-ACL-DCSYNC-RIGHTS-001",
    version="1.0",
    title="Observed directory replication rights require access review",
    source_types=("user", "group", "computer", "domain"),
    target_type="domain",
    relationship_type="dcsync_replication_rights",
    direction="principal -> domain naming context with both observed replication ACEs",
    required_evidence=(
        "A typed GetChanges relationship and a typed GetChangesAll relationship from the same "
        "principal to the same modeled domain object.",
        "Both relationship record IDs and their source provenance, when present.",
    ),
    target_rids=(),
    prerequisites=(
        "Both ACEs are current, apply to the relevant domain naming context, and grant rather "
        "than deny their control access rights.",
        "The principal's effective token includes the trustee and both rights pass the directory "
        "access checks.",
    ),
    limitations=(
        "SharpHound relationship records do not independently verify allow/deny semantics, "
        "inheritance, effective token state, or current directory state.",
        "The paired records are a review lead for replication rights, not proof that directory "
        "secrets can be replicated or that a live attack is possible.",
    ),
    security_implication=(
        "If both rights are effective on the domain naming context, they may permit directory "
        "replication operations with serious security impact; the imported records alone do not "
        "establish effective replication or access to particular secret attributes."
    ),
    reference="https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/c61ae7fd-c50f-4813-a8d2-ef81d4b48499",
)

_COMPUTER_RELATIONSHIP_DETAILS: dict[str, tuple[str, str, str, tuple[str, ...]]] = {
    "admin_to": (
        "LATTICE-AD-COMPUTER-ADMIN-TO-001",
        "Observed local administrator relationship requires review",
        (
            "If current and correctly resolved, this relationship indicates the principal was "
            "reported in the computer's local Administrators group; it does not establish a "
            "usable remote path."
        ),
        (
            "The source record represents current local Administrators membership and the local "
            "group enumeration is complete.",
            "The principal's effective token and the target computer's local policy are not "
            "established by the relationship alone.",
        ),
    ),
    "can_rdp": (
        "LATTICE-AD-COMPUTER-CAN-RDP-001",
        "Observed Remote Desktop eligibility requires review",
        (
            "If current and applicable, this relationship indicates the principal was reported "
            "in the computer's Remote Desktop Users group; it does not establish that an "
            "interactive logon is permitted or reachable."
        ),
        (
            "The source record represents current Remote Desktop Users membership.",
            "Remote logon rights, deny policies, service state, network reachability, and the "
            "principal's effective token remain unknown.",
        ),
    ),
    "can_dcom": (
        "LATTICE-AD-COMPUTER-CAN-DCOM-001",
        "Observed DCOM eligibility requires review",
        (
            "If current and applicable, this relationship indicates the principal was reported "
            "in the computer's Distributed COM Users group; it does not establish access to a "
            "particular DCOM application or a usable remote path."
        ),
        (
            "The source record represents current Distributed COM Users membership.",
            "DCOM configuration, application permissions, service state, network reachability, "
            "and the principal's effective token remain unknown.",
        ),
    ),
    "can_ps_remote": (
        "LATTICE-AD-COMPUTER-CAN-PSREMOTE-001",
        "Observed PowerShell remoting eligibility requires review",
        (
            "If current and applicable, this relationship indicates the principal was reported "
            "in the computer's remote management group; it does not establish WinRM availability "
            "or a usable remote session."
        ),
        (
            "The source record represents current remote management group membership.",
            "WinRM configuration, service state, endpoint authorization, network reachability, "
            "and the principal's effective token remain unknown.",
        ),
    ),
    "has_session": (
        "LATTICE-AD-COMPUTER-HAS-SESSION-001",
        "Observed user session requires exposure review",
        (
            "The collection reported a session for this principal on the computer; the record "
            "does not establish that the session is still active or that credentials or processes "
            "are accessible."
        ),
        (
            "The session record is correctly correlated to the principal and computer and is "
            "recent enough for the review question.",
            "Session state, logon type, process access, credential exposure, and local "
            "protections are not established by this record.",
        ),
    ),
    "allowed_to_delegate": (
        "LATTICE-AD-DELEGATION-CONSTRAINED-001",
        "Observed constrained-delegation relationship requires review",
        (
            "The collection reports that this account may delegate to the target service "
            "computer; the edge does not establish a usable ticket or the exact service "
            "principal scope."
        ),
        (
            "The delegation target resolution is current and correctly identifies the "
            "computer service target.",
            "The service principal name, protocol-transition setting, account state, and "
            "effective ticket behavior are not established by this edge.",
        ),
    ),
    "allowed_to_act": (
        "LATTICE-AD-DELEGATION-RBCD-001",
        "Observed resource-based delegation relationship requires review",
        (
            "The collection reports this principal as allowed to act on behalf of users to "
            "the target computer; the edge does not establish that the delegation descriptor "
            "is currently effective."
        ),
        (
            "The relationship is correctly derived from the target computer's resource-based "
            "delegation descriptor.",
            "ACE allow/deny semantics, descriptor freshness, principal control, and service-side "
            "applicability are not independently verified.",
        ),
    ),
}
_COMPUTER_RELATIONSHIP_SOURCE_TYPES: dict[str, tuple[str, ...]] = {
    relationship_type: ("user", "group", "computer")
    for relationship_type in _COMPUTER_RELATIONSHIP_DETAILS
}
_COMPUTER_RELATIONSHIP_SOURCE_TYPES["allowed_to_delegate"] = ("user", "computer")
# A group does not own an interactive or network logon session. A group source
# is therefore retained as graph evidence but is outside the session rule's
# modeled principal scope.
_COMPUTER_RELATIONSHIP_SOURCE_TYPES["has_session"] = ("user", "computer")
_COMPUTER_RELATIONSHIP_VERSIONS = {"has_session": "1.1"}

COMPUTER_RELATIONSHIP_RULES = tuple(
    SecurityRule(
        rule_id=details[0],
        version=_COMPUTER_RELATIONSHIP_VERSIONS.get(relationship_type, "1.0"),
        title=details[1],
        source_types=_COMPUTER_RELATIONSHIP_SOURCE_TYPES[relationship_type],
        target_type="computer",
        relationship_type=relationship_type,
        direction="observed principal -> computer",
        required_evidence=(
            f"A validated SharpHound {relationship_type} relationship with both typed endpoints.",
            "The relationship record ID and source provenance, when present.",
        ),
        target_rids=(),
        prerequisites=details[3],
        limitations=(
            "The imported edge is a collection-time observation and is not independently "
            "verified against live directory or computer state.",
            "This rule creates a review lead only; it does not validate an attack transition or "
            "a remote access path.",
        ),
        security_implication=details[2],
        reference="https://github.com/SpecterOps/SharpHound",
    )
    for relationship_type, details in _COMPUTER_RELATIONSHIP_DETAILS.items()
)
_COMPUTER_RULES_BY_TYPE = {rule.relationship_type: rule for rule in COMPUTER_RELATIONSHIP_RULES}

_PRIVILEGED_GROUPS = {
    512: "Domain Admins",
    518: "Schema Admins",
    519: "Enterprise Admins",
}
_DOMAIN_SID = re.compile(r"^S-1-5-21-(\d+-\d+-\d+)-(\d+)$", re.IGNORECASE)


def list_rules() -> tuple[SecurityRule, ...]:
    """Return the currently implemented deterministic rule catalogue."""
    return (
        PRIVILEGED_MEMBERSHIP_RULE,
        PRIMARY_GROUP_PRIVILEGED_RULE,
        GENERIC_ALL_RULE,
        GENERIC_WRITE_RULE,
        FORCE_CHANGE_PASSWORD_RULE,
        WRITE_DACL_RULE,
        WRITE_OWNER_RULE,
        ALL_EXTENDED_RIGHTS_RULE,
        DCSYNC_RULE,
        *COMPUTER_RELATIONSHIP_RULES,
        UNCONSTRAINED_DELEGATION_RULE,
        GPO_LINK_SCOPE_RULE,
        DOMAIN_TRUST_RULE,
        MEMBERSHIP_PATH_REVIEW_RULE,
    )


def get_rule(rule_id: str) -> SecurityRule | None:
    """Look up one rule by stable identifier."""
    return next((rule for rule in list_rules() if rule.rule_id == rule_id), None)


def _membership_graph(
    dataset: DirectoryDataset,
) -> tuple[
    dict[str, DirectoryObject], dict[str, str], dict[str, list[tuple[str, str]]], dict[str, str]
]:
    objects_by_id = {item.id: item for item in dataset.objects}
    object_types = {item.id: item.type.value for item in dataset.objects}
    adjacency: dict[str, list[tuple[str, str]]] = {}
    for relationship in dataset.relationships:
        if relationship.type.value != PRIVILEGED_MEMBERSHIP_RULE.relationship_type:
            continue
        adjacency.setdefault(relationship.source_id, []).append(
            (relationship.target_id, relationship.id)
        )
    for edges in adjacency.values():
        edges.sort()

    privileged: dict[str, str] = {}
    for group in dataset.objects:
        if group.type.value != PRIVILEGED_MEMBERSHIP_RULE.target_type:
            continue
        match = _DOMAIN_SID.fullmatch(group.id)
        if match is not None and int(match.group(2)) in PRIVILEGED_MEMBERSHIP_RULE.target_rids:
            privileged[group.id] = _PRIVILEGED_GROUPS[int(match.group(2))]
    return objects_by_id, object_types, adjacency, privileged


def _expand_to_privileged(
    source_id: str,
    start_id: str,
    initial_relationships: tuple[str, ...],
    initial_objects: tuple[str, ...],
    *,
    rule: SecurityRule,
    adjacency: dict[str, list[tuple[str, str]]],
    object_types: dict[str, str],
    privileged: dict[str, str],
    expansions: int,
) -> tuple[list[RuleEvidence], int]:
    evidence: list[RuleEvidence] = []
    if initial_relationships and start_id in privileged:
        evidence.append(
            RuleEvidence(
                rule=rule,
                relationship_ids=initial_relationships,
                source_id=source_id,
                target_id=start_id,
                privilege_group=privileged[start_id],
            )
        )
    if object_types.get(start_id) != "group" and start_id != source_id:
        return evidence, expansions
    queue: deque[tuple[str, tuple[str, ...], tuple[str, ...]]] = deque(
        [(start_id, initial_relationships, initial_objects)]
    )
    visited = set(initial_objects)
    while queue:
        current, relationship_ids, object_ids = queue.popleft()
        if len(relationship_ids) >= 16:
            continue
        for target, relationship_id in adjacency.get(current, ()):
            expansions += 1
            if expansions > 1_000_000:
                raise RuleEvaluationError(
                    "privileged membership evaluation exceeded its relationship limit"
                )
            if target in object_ids or target not in object_types:
                continue
            path_relationships = (*relationship_ids, relationship_id)
            if target in privileged:
                evidence.append(
                    RuleEvidence(
                        rule=rule,
                        relationship_ids=path_relationships,
                        source_id=source_id,
                        target_id=target,
                        privilege_group=privileged[target],
                    )
                )
            if target not in visited and object_types[target] == "group":
                visited.add(target)
                queue.append((target, path_relationships, (*object_ids, target)))
    return evidence, expansions


def _sorted_rule_evidence(evidence: list[RuleEvidence]) -> tuple[RuleEvidence, ...]:
    return tuple(
        sorted(
            evidence,
            key=lambda item: (
                item.rule.rule_id,
                item.source_id,
                item.target_id,
                item.relationship_ids,
            ),
        )
    )


def evaluate_membership_transitions(dataset: DirectoryDataset) -> tuple[RuleEvidence, ...]:
    """Return bounded direct or nested membership paths to recognized privileged groups."""
    _, object_types, adjacency, privileged = _membership_graph(dataset)
    evidence: list[RuleEvidence] = []
    expansions = 0
    for source in sorted(dataset.objects, key=lambda item: item.id):
        if source.type.value not in PRIVILEGED_MEMBERSHIP_RULE.source_types:
            continue
        found, expansions = _expand_to_privileged(
            source.id,
            source.id,
            (),
            (source.id,),
            rule=PRIVILEGED_MEMBERSHIP_RULE,
            adjacency=adjacency,
            object_types=object_types,
            privileged=privileged,
            expansions=expansions,
        )
        evidence.extend(found)
    return _sorted_rule_evidence(evidence)


def evaluate_primary_group_transitions(dataset: DirectoryDataset) -> tuple[RuleEvidence, ...]:
    """Return bounded primary-group paths (direct or nested member_of) to privileged groups."""
    objects_by_id, object_types, adjacency, privileged = _membership_graph(dataset)
    evidence: list[RuleEvidence] = []
    expansions = 0
    primary_relationships = sorted(
        (
            item
            for item in dataset.relationships
            if item.type.value == PRIMARY_GROUP_PRIVILEGED_RULE.relationship_type
        ),
        key=lambda item: (item.source_id, item.target_id, item.id),
    )
    for relationship in primary_relationships:
        if (
            relationship.source_id not in objects_by_id
            or relationship.target_id not in objects_by_id
        ):
            continue
        if object_types[relationship.source_id] not in PRIMARY_GROUP_PRIVILEGED_RULE.source_types:
            continue
        if object_types[relationship.target_id] != PRIMARY_GROUP_PRIVILEGED_RULE.target_type:
            continue
        found, expansions = _expand_to_privileged(
            relationship.source_id,
            relationship.target_id,
            (relationship.id,),
            (relationship.source_id, relationship.target_id),
            rule=PRIMARY_GROUP_PRIVILEGED_RULE,
            adjacency=adjacency,
            object_types=object_types,
            privileged=privileged,
            expansions=expansions,
        )
        evidence.extend(found)
    return _sorted_rule_evidence(evidence)


def evaluate_generic_all_permissions(dataset: DirectoryDataset) -> tuple[PermissionEvidence, ...]:
    """Return directly observed GenericAll ACE evidence without asserting effective access."""
    objects = {item.id: item for item in dataset.objects}
    evidence: list[PermissionEvidence] = []
    for relationship in dataset.relationships:
        if relationship.type.value != GENERIC_ALL_RULE.relationship_type:
            continue
        source = objects.get(relationship.source_id)
        target = objects.get(relationship.target_id)
        if (
            source is None
            or target is None
            or source.type.value not in GENERIC_ALL_RULE.source_types
        ):
            continue
        evidence.append(
            PermissionEvidence(
                rule=GENERIC_ALL_RULE,
                relationship_id=relationship.id,
                source_id=source.id,
                target_id=target.id,
            )
        )
    return tuple(
        sorted(evidence, key=lambda item: (item.source_id, item.target_id, item.relationship_id))
    )


def evaluate_force_change_password_permissions(
    dataset: DirectoryDataset,
) -> tuple[PermissionEvidence, ...]:
    """Return ForceChangePassword ACEs only when their target is a modeled account object."""
    objects = {item.id: item for item in dataset.objects}
    evidence: list[PermissionEvidence] = []
    for relationship in dataset.relationships:
        if relationship.type.value != FORCE_CHANGE_PASSWORD_RULE.relationship_type:
            continue
        source = objects.get(relationship.source_id)
        target = objects.get(relationship.target_id)
        if (
            source is None
            or target is None
            or source.type.value not in FORCE_CHANGE_PASSWORD_RULE.source_types
            or target.type.value not in {"user", "computer"}
        ):
            continue
        evidence.append(
            PermissionEvidence(
                rule=FORCE_CHANGE_PASSWORD_RULE,
                relationship_id=relationship.id,
                source_id=source.id,
                target_id=target.id,
            )
        )
    return tuple(
        sorted(evidence, key=lambda item: (item.source_id, item.target_id, item.relationship_id))
    )


def evaluate_write_dacl_permissions(dataset: DirectoryDataset) -> tuple[PermissionEvidence, ...]:
    """Return directly observed WriteDacl evidence for supported principals and objects."""
    objects = {item.id: item for item in dataset.objects}
    evidence: list[PermissionEvidence] = []
    for relationship in dataset.relationships:
        if relationship.type.value != WRITE_DACL_RULE.relationship_type:
            continue
        source = objects.get(relationship.source_id)
        target = objects.get(relationship.target_id)
        if (
            source is None
            or target is None
            or source.type.value not in WRITE_DACL_RULE.source_types
        ):
            continue
        evidence.append(
            PermissionEvidence(
                rule=WRITE_DACL_RULE,
                relationship_id=relationship.id,
                source_id=source.id,
                target_id=target.id,
            )
        )
    return tuple(
        sorted(evidence, key=lambda item: (item.source_id, item.target_id, item.relationship_id))
    )


def evaluate_write_owner_permissions(dataset: DirectoryDataset) -> tuple[PermissionEvidence, ...]:
    """Return directly observed WriteOwner evidence for supported principals and objects."""
    objects = {item.id: item for item in dataset.objects}
    evidence: list[PermissionEvidence] = []
    for relationship in dataset.relationships:
        if relationship.type.value != WRITE_OWNER_RULE.relationship_type:
            continue
        source = objects.get(relationship.source_id)
        target = objects.get(relationship.target_id)
        if (
            source is None
            or target is None
            or source.type.value not in WRITE_OWNER_RULE.source_types
        ):
            continue
        evidence.append(
            PermissionEvidence(
                rule=WRITE_OWNER_RULE,
                relationship_id=relationship.id,
                source_id=source.id,
                target_id=target.id,
            )
        )
    return tuple(
        sorted(evidence, key=lambda item: (item.source_id, item.target_id, item.relationship_id))
    )


def evaluate_all_extended_rights_permissions(
    dataset: DirectoryDataset,
) -> tuple[PermissionEvidence, ...]:
    """Return observed AllExtendedRights ACEs for supported principals and objects."""
    objects = {item.id: item for item in dataset.objects}
    evidence: list[PermissionEvidence] = []
    for relationship in dataset.relationships:
        if relationship.type.value != ALL_EXTENDED_RIGHTS_RULE.relationship_type:
            continue
        source = objects.get(relationship.source_id)
        target = objects.get(relationship.target_id)
        if (
            source is None
            or target is None
            or source.type.value not in ALL_EXTENDED_RIGHTS_RULE.source_types
        ):
            continue
        evidence.append(
            PermissionEvidence(
                rule=ALL_EXTENDED_RIGHTS_RULE,
                relationship_id=relationship.id,
                source_id=source.id,
                target_id=target.id,
            )
        )
    return tuple(
        sorted(evidence, key=lambda item: (item.source_id, item.target_id, item.relationship_id))
    )


def evaluate_dcsync_permissions(dataset: DirectoryDataset) -> tuple[PermissionEvidence, ...]:
    """Find same-principal/domain pairs containing both imported replication rights."""
    objects = {item.id: item for item in dataset.objects}
    by_pair: dict[tuple[str, str], dict[str, list[str]]] = {}
    required_types = {"dcsync_get_changes", "dcsync_get_changes_all"}
    for relationship in dataset.relationships:
        kind = relationship.type.value
        if kind not in required_types:
            continue
        source = objects.get(relationship.source_id)
        target = objects.get(relationship.target_id)
        if (
            source is None
            or target is None
            or source.type.value not in DCSYNC_RULE.source_types
            or target.type.value != DCSYNC_RULE.target_type
        ):
            continue
        by_pair.setdefault((source.id, target.id), {}).setdefault(kind, []).append(relationship.id)

    evidence: list[PermissionEvidence] = []
    for (source_id, target_id), rights in sorted(by_pair.items()):
        if not required_types.issubset(rights):
            continue
        get_changes = tuple(sorted(rights["dcsync_get_changes"]))
        get_changes_all = tuple(sorted(rights["dcsync_get_changes_all"]))
        evidence.append(
            PermissionEvidence(
                rule=DCSYNC_RULE,
                relationship_id=get_changes[0],
                additional_relationship_ids=(*get_changes[1:], *get_changes_all),
                source_id=source_id,
                target_id=target_id,
            )
        )
    return tuple(evidence)


def evaluate_computer_relationships(dataset: DirectoryDataset) -> tuple[PermissionEvidence, ...]:
    """Return bounded, direct evidence for modeled computer access and session edges."""
    objects = {item.id: item for item in dataset.objects}
    evidence: list[PermissionEvidence] = []
    for relationship in dataset.relationships:
        rule = _COMPUTER_RULES_BY_TYPE.get(relationship.type.value)
        if rule is None:
            continue
        source = objects.get(relationship.source_id)
        target = objects.get(relationship.target_id)
        if (
            source is None
            or target is None
            or source.type.value not in rule.source_types
            or target.type.value != rule.target_type
        ):
            continue
        evidence.append(
            PermissionEvidence(
                rule=rule,
                relationship_id=relationship.id,
                source_id=source.id,
                target_id=target.id,
            )
        )
    return tuple(
        sorted(
            evidence,
            key=lambda item: (
                item.rule.rule_id,
                item.source_id,
                item.target_id,
                item.relationship_id,
            ),
        )
    )


def evaluate_unconstrained_delegation(dataset: DirectoryDataset) -> tuple[PropertyEvidence, ...]:
    """Return explicit true unconstrained-delegation properties on user/computer objects."""
    return tuple(
        sorted(
            (
                PropertyEvidence(
                    rule=UNCONSTRAINED_DELEGATION_RULE,
                    object_id=item.id,
                    property_name="unconstrained_delegation",
                )
                for item in dataset.objects
                if item.type.value in UNCONSTRAINED_DELEGATION_RULE.source_types
                and item.unconstrained_delegation is True
            ),
            key=lambda evidence: evidence.object_id,
        )
    )


def evaluate_generic_write_permissions(dataset: DirectoryDataset) -> tuple[PermissionEvidence, ...]:
    """Return directly observed GenericWrite ACE evidence for supported objects."""
    objects = {item.id: item for item in dataset.objects}
    evidence: list[PermissionEvidence] = []
    for relationship in dataset.relationships:
        if relationship.type.value != GENERIC_WRITE_RULE.relationship_type:
            continue
        source = objects.get(relationship.source_id)
        target = objects.get(relationship.target_id)
        if (
            source is None
            or target is None
            or source.type.value not in GENERIC_WRITE_RULE.source_types
        ):
            continue
        evidence.append(
            PermissionEvidence(
                rule=GENERIC_WRITE_RULE,
                relationship_id=relationship.id,
                source_id=source.id,
                target_id=target.id,
            )
        )
    return tuple(
        sorted(evidence, key=lambda item: (item.source_id, item.target_id, item.relationship_id))
    )


def _privileged_scope_object_ids(dataset: DirectoryDataset) -> set[str]:
    _, _, _, privileged_groups = _membership_graph(dataset)
    privileged = set(privileged_groups)
    privileged.update(item.source_id for item in evaluate_membership_transitions(dataset))
    privileged.update(item.source_id for item in evaluate_primary_group_transitions(dataset))
    privileged.update(item.object_id for item in evaluate_unconstrained_delegation(dataset))
    return privileged


def _contained_privileged_objects(
    start_id: str,
    *,
    contains_adjacency: dict[str, list[tuple[str, str]]],
    object_types: dict[str, str],
    privileged_objects: set[str],
    expansions: int,
) -> tuple[tuple[str, ...], tuple[str, ...], int]:
    queue: deque[tuple[str, int, tuple[str, ...]]] = deque([(start_id, 0, ())])
    visited: set[str] = {start_id}
    found_objects: set[str] = set()
    used_relationships: set[str] = set()
    while queue:
        current, depth, path_rels = queue.popleft()
        if depth >= 16:
            continue
        for child_id, relationship_id in contains_adjacency.get(current, ()):
            expansions += 1
            if expansions > 1_000_000:
                raise RuleEvaluationError("OU containment evaluation exceeded its expansion limit")
            if child_id not in object_types:
                continue
            next_rels = (*path_rels, relationship_id)
            if child_id in privileged_objects:
                found_objects.add(child_id)
                used_relationships.update(next_rels)
            if child_id not in visited and object_types[child_id] == "ou":
                visited.add(child_id)
                queue.append((child_id, depth + 1, next_rels))
    return tuple(sorted(found_objects)), tuple(sorted(used_relationships)), expansions


def evaluate_gpo_link_scope(dataset: DirectoryDataset) -> tuple[GpoLinkEvidence, ...]:
    """Return observed gpo_link records targeting a domain or privileged-containing OU."""
    objects = {item.id: item for item in dataset.objects}
    object_types = {item.id: item.type.value for item in dataset.objects}
    privileged_objects = _privileged_scope_object_ids(dataset)
    contains_adjacency: dict[str, list[tuple[str, str]]] = {}
    for relationship in dataset.relationships:
        if relationship.type.value == "contains":
            contains_adjacency.setdefault(relationship.source_id, []).append(
                (relationship.target_id, relationship.id)
            )
    for children in contains_adjacency.values():
        children.sort()

    evidence: list[GpoLinkEvidence] = []
    expansions = 0
    for relationship in dataset.relationships:
        if relationship.type.value != GPO_LINK_SCOPE_RULE.relationship_type:
            continue
        source = objects.get(relationship.source_id)
        target = objects.get(relationship.target_id)
        if source is None or target is None:
            continue
        if source.type.value != "gpo" or target.type.value not in {"ou", "domain"}:
            continue
        contained_priv, containment_ids, expansions = _contained_privileged_objects(
            target.id,
            contains_adjacency=contains_adjacency,
            object_types=object_types,
            privileged_objects=privileged_objects,
            expansions=expansions,
        )
        if target.type.value == "ou" and not contained_priv:
            continue
        evidence.append(
            GpoLinkEvidence(
                rule=GPO_LINK_SCOPE_RULE,
                relationship_id=relationship.id,
                source_id=source.id,
                target_id=target.id,
                target_type=target.type.value,
                enforced=relationship.enforced,
                blocks_inheritance=target.blocks_inheritance if target.type.value == "ou" else None,
                privileged_object_ids=contained_priv or (target.id,),
                containment_relationship_ids=containment_ids,
            )
        )
    return tuple(
        sorted(evidence, key=lambda item: (item.source_id, item.target_id, item.relationship_id))
    )


def evaluate_domain_trusts(dataset: DirectoryDataset) -> tuple[DomainTrustEvidence, ...]:
    """Return observed cross-domain trust records excluding disabled trusts."""
    objects = {item.id: item for item in dataset.objects}
    evidence: list[DomainTrustEvidence] = []
    for relationship in dataset.relationships:
        if relationship.type.value != DOMAIN_TRUST_RULE.relationship_type:
            continue
        source = objects.get(relationship.source_id)
        target = objects.get(relationship.target_id)
        if source is None or target is None or source.id == target.id:
            continue
        if source.type.value != "domain" or target.type.value != "domain":
            continue
        direction = (
            relationship.trust_direction.value if relationship.trust_direction is not None else None
        )
        if direction == "disabled":
            continue
        trust_type = relationship.trust_type.value if relationship.trust_type is not None else None
        evidence.append(
            DomainTrustEvidence(
                rule=DOMAIN_TRUST_RULE,
                relationship_id=relationship.id,
                source_id=source.id,
                target_id=target.id,
                trust_direction=direction,
                trust_type=trust_type,
                sid_filtering_enabled=relationship.sid_filtering_enabled,
            )
        )
    return tuple(
        sorted(evidence, key=lambda item: (item.source_id, item.target_id, item.relationship_id))
    )


def evaluate_unmodeled_observations(dataset: DirectoryDataset) -> tuple[UnmodeledObservation, ...]:
    """Return observed relationships that no implemented rule can evaluate.

    The importer preserves these records rather than discarding them, but no
    versioned rule currently interprets them. Reporting them explicitly keeps a
    silent absence of findings from being read as a clean result.
    """
    objects = {item.id: item for item in dataset.objects}
    replication_pairs: dict[tuple[str, str], set[str]] = {}
    for relationship in dataset.relationships:
        if relationship.type.value in {"dcsync_get_changes", "dcsync_get_changes_all"}:
            replication_pairs.setdefault(
                (relationship.source_id, relationship.target_id), set()
            ).add(relationship.type.value)
    observations: list[UnmodeledObservation] = []
    for relationship in dataset.relationships:
        computer_rule = _COMPUTER_RULES_BY_TYPE.get(relationship.type.value)
        if computer_rule is not None:
            source = objects.get(relationship.source_id)
            target = objects.get(relationship.target_id)
            if source is not None and source.type.value not in computer_rule.source_types:
                observations.append(
                    UnmodeledObservation(
                        relationship_id=relationship.id,
                        relationship_type=relationship.type.value,
                        source_id=relationship.source_id,
                        target_id=relationship.target_id,
                        reason=(
                            f"source type {source.type.value!r} is outside the "
                            f"{computer_rule.rule_id} source scope; no computer-relationship "
                            "finding was generated"
                        ),
                    )
                )
                continue
            if target is not None and target.type.value != computer_rule.target_type:
                observations.append(
                    UnmodeledObservation(
                        relationship_id=relationship.id,
                        relationship_type=relationship.type.value,
                        source_id=relationship.source_id,
                        target_id=relationship.target_id,
                        reason=(
                            f"target type {target.type.value!r} is outside the "
                            f"{computer_rule.rule_id} target scope; no computer-relationship "
                            "finding was generated"
                        ),
                    )
                )
                continue
        if relationship.type.value == "primary_group":
            source = objects.get(relationship.source_id)
            target = objects.get(relationship.target_id)
            if (
                source is not None
                and source.type.value not in PRIMARY_GROUP_PRIVILEGED_RULE.source_types
            ):
                observations.append(
                    UnmodeledObservation(
                        relationship_id=relationship.id,
                        relationship_type=relationship.type.value,
                        source_id=relationship.source_id,
                        target_id=relationship.target_id,
                        reason=(
                            f"source type {source.type.value!r} is outside the "
                            f"{PRIMARY_GROUP_PRIVILEGED_RULE.rule_id} source scope; no "
                            "primary-group finding was generated"
                        ),
                    )
                )
            elif (
                target is not None
                and target.type.value != PRIMARY_GROUP_PRIVILEGED_RULE.target_type
            ):
                observations.append(
                    UnmodeledObservation(
                        relationship_id=relationship.id,
                        relationship_type=relationship.type.value,
                        source_id=relationship.source_id,
                        target_id=relationship.target_id,
                        reason=(
                            f"target type {target.type.value!r} is outside the "
                            f"{PRIMARY_GROUP_PRIVILEGED_RULE.rule_id} target scope; no "
                            "primary-group finding was generated"
                        ),
                    )
                )
        elif relationship.type.value == "force_change_password":
            target = objects.get(relationship.target_id)
            if target is None or target.type.value not in {"user", "computer"}:
                observations.append(
                    UnmodeledObservation(
                        relationship_id=relationship.id,
                        relationship_type=relationship.type.value,
                        source_id=relationship.source_id,
                        target_id=relationship.target_id,
                        reason=(
                            "ForceChangePassword target is not a modeled user or computer; "
                            "no password-reset rule finding was generated"
                        ),
                    )
                )
        elif relationship.type.value in {"dcsync_get_changes", "dcsync_get_changes_all"}:
            observed_types = replication_pairs.get(
                (relationship.source_id, relationship.target_id), set()
            )
            if observed_types != {"dcsync_get_changes", "dcsync_get_changes_all"}:
                observations.append(
                    UnmodeledObservation(
                        relationship_id=relationship.id,
                        relationship_type=relationship.type.value,
                        source_id=relationship.source_id,
                        target_id=relationship.target_id,
                        reason=(
                            "a replication right was observed without the complementary "
                            "GetChanges/GetChangesAll pair; no DCSync rule finding was generated"
                        ),
                    )
                )
        elif relationship.type.value == "gpo_link":
            source = objects.get(relationship.source_id)
            target = objects.get(relationship.target_id)
            if (
                source is None
                or target is None
                or source.type.value != "gpo"
                or target.type.value not in {"ou", "domain"}
            ):
                observations.append(
                    UnmodeledObservation(
                        relationship_id=relationship.id,
                        relationship_type=relationship.type.value,
                        source_id=relationship.source_id,
                        target_id=relationship.target_id,
                        reason=(
                            "gpo_link endpoints are outside the LATTICE-AD-GPO-LINK-SCOPE-001 "
                            "gpo -> ou|domain scope; no GPO scope finding was generated"
                        ),
                    )
                )
        elif relationship.type.value == "domain_trust":
            source = objects.get(relationship.source_id)
            target = objects.get(relationship.target_id)
            if (
                source is None
                or target is None
                or source.id == target.id
                or source.type.value != "domain"
                or target.type.value != "domain"
            ):
                observations.append(
                    UnmodeledObservation(
                        relationship_id=relationship.id,
                        relationship_type=relationship.type.value,
                        source_id=relationship.source_id,
                        target_id=relationship.target_id,
                        reason=(
                            "domain_trust endpoints must be two distinct domain objects for "
                            "LATTICE-AD-DOMAIN-TRUST-001; no trust finding was generated"
                        ),
                    )
                )
            elif (
                relationship.trust_direction is not None
                and relationship.trust_direction.value == "disabled"
            ):
                observations.append(
                    UnmodeledObservation(
                        relationship_id=relationship.id,
                        relationship_type=relationship.type.value,
                        source_id=relationship.source_id,
                        target_id=relationship.target_id,
                        reason=(
                            "domain trust direction is 'disabled'; no active cross-domain trust "
                            "finding was generated"
                        ),
                    )
                )
    return tuple(
        sorted(
            observations,
            key=lambda item: (
                item.relationship_type,
                item.source_id,
                item.target_id,
                item.relationship_id,
            ),
        )
    )
