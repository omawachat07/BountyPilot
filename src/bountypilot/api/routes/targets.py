"""Target and engagement management routes."""

import ipaddress

from fastapi import APIRouter, Depends, HTTPException, status

from bountypilot.api.database import get_repository
from bountypilot.api.schemas.auth import UserResponse
from bountypilot.api.schemas.targets import (
    AuthorizationCreate,
    AuthorizationRecordResponse,
    TargetCreate,
    TargetDefinitionResponse,
    TargetResponse,
)
from bountypilot.api.security import get_current_analyst, rate_limit_guard
from bountypilot.core.enums import AssessmentStatus, AuditEventType
from bountypilot.core.exceptions import RecordNotFoundError
from bountypilot.core.models import (
    AuditEvent,
    AuthorizationRecord,
    TargetDefinition,
    classify_target_environment,
    utc_now,
)
from bountypilot.engagements.models import Engagement
from bountypilot.scope.ip_guard import evaluate_ip_address, is_cloud_metadata_hostname
from bountypilot.scope.normalizer import normalize_target_url
from bountypilot.storage.repository import Repository

router = APIRouter(
    prefix="/targets", tags=["Targets & Scope"], dependencies=[Depends(rate_limit_guard)]
)


def _to_target_response(eng: Engagement) -> TargetResponse:
    t = eng.target_definition
    target_def_resp = TargetDefinitionResponse(
        raw_target=t.raw_target,
        normalized_url=t.normalized_url,
        scheme=t.scheme,
        hostname=t.hostname,
        port=t.port,
        path=t.path,
        allow_subdomains=t.allow_subdomains,
        allow_private_network=t.allow_private_network,
        allowed_ports=t.allowed_ports,
        additional_hostnames=t.additional_hostnames,
        wildcard_patterns=t.wildcard_patterns,
        excluded_patterns=t.excluded_patterns,
        ip_ranges=t.ip_ranges,
        environment=t.environment,
        archived=t.archived,
    )
    auth_resp = None
    if eng.authorization:
        auth_resp = AuthorizationRecordResponse(
            record_id=eng.authorization.record_id,
            analyst_name=eng.authorization.analyst_name,
            target_summary=eng.authorization.target_summary,
            acknowledged_at=eng.authorization.acknowledged_at,
            assertion_text=eng.authorization.assertion_text,
            authorization_basis=eng.authorization.authorization_basis,
            permitted_methods=eng.authorization.permitted_methods,
            starts_at=eng.authorization.starts_at,
            expires_at=eng.authorization.expires_at,
        )

    return TargetResponse(
        engagement_id=eng.engagement_id,
        program_id=eng.program_id,
        name=eng.name,
        description=eng.description,
        created_at=eng.created_at,
        status=eng.status.value if hasattr(eng.status, "value") else str(eng.status),
        is_authorized=eng.is_authorized,
        archived=eng.archived,
        target_definition=target_def_resp,
        authorization=auth_resp,
    )


@router.get("", response_model=list[TargetResponse])
def list_targets(
    include_archived: bool = False,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> list[TargetResponse]:
    """List all registered target engagements scoped to current tenant/analyst."""
    engagements = repo.list_engagements(
        owner_id=analyst.username, include_archived=include_archived
    )
    return [_to_target_response(e) for e in engagements]


@router.post("", response_model=TargetResponse, status_code=status.HTTP_201_CREATED)
def create_target(
    payload: TargetCreate,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> TargetResponse:
    """Create a new assessment target with strict scope definition."""
    try:
        norm = normalize_target_url(payload.raw_target)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Target URL normalization failed: {exc}",
        ) from exc

    # Unconditional cloud metadata protection
    if is_cloud_metadata_hostname(norm.hostname):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Target hostname '{norm.hostname}' matches cloud metadata and is unconditionally forbidden.",
        )

    # Validate loopback/private network policies
    test_ip = "127.0.0.1" if norm.hostname.lower() == "localhost" else norm.hostname
    try:
        ipaddress.ip_address(test_ip)
        is_allowed, reason = evaluate_ip_address(
            test_ip, allow_private_network=payload.allow_private_network
        )
        if not is_allowed:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=reason,
            )
    except ValueError:
        pass  # Standard DNS domain: ScopeGuard enforces resolution and DNS pinning at request dispatch

    ports = list(payload.allowed_ports)
    if norm.port not in ports:
        ports.append(norm.port)

    # Validate additional hostnames for safe syntax and cloud metadata prohibition
    sanitized_additional_hosts: list[str] = []
    for host in payload.additional_hostnames:
        h_clean = host.strip().lower()
        if not h_clean:
            continue
        if is_cloud_metadata_hostname(h_clean):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Additional hostname '{h_clean}' matches cloud metadata and is forbidden.",
            )
        sanitized_additional_hosts.append(h_clean)

    # Classify environment correctly (ensures loopback is never mislabelled as production)
    env = classify_target_environment(norm.hostname, payload.environment)

    target_def = TargetDefinition(
        raw_target=payload.raw_target.strip(),
        normalized_url=norm.url,
        scheme=norm.scheme,
        hostname=norm.hostname,
        port=norm.port,
        path=norm.path,
        allow_subdomains=payload.allow_subdomains,
        allow_private_network=payload.allow_private_network,
        allowed_ports=sorted(set(ports)),
        additional_hostnames=sanitized_additional_hosts,
        wildcard_patterns=payload.wildcard_patterns,
        excluded_patterns=payload.excluded_patterns,
        ip_ranges=payload.ip_ranges,
        environment=env,
    )

    auth = None
    if payload.analyst_name and payload.analyst_name.strip():
        auth = AuthorizationRecord(
            analyst_name=payload.analyst_name.strip(),
            target_summary=norm.url,
            authorization_basis=payload.authorization_basis,
            permitted_methods=payload.permitted_methods,
        )

    eng = Engagement(
        program_id=payload.program_id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        target_definition=target_def,
        authorization=auth,
        status=AssessmentStatus.PENDING,
        owner_id=analyst.username,
    )
    repo.save_engagement(eng)

    repo.save_audit_event(
        AuditEvent(
            engagement_id=eng.engagement_id,
            event_type=AuditEventType.ENGAGEMENT_CREATED,
            description=f"Created engagement '{eng.name}' for target '{norm.url}'.",
            details={"target": norm.url},
        )
    )

    return _to_target_response(eng)


@router.get("/{engagement_id}", response_model=TargetResponse)
def get_target(
    engagement_id: str,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> TargetResponse:
    """Get details of a specific target engagement."""
    try:
        eng = repo.get_engagement(engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        ) from None
    return _to_target_response(eng)


@router.post("/{engagement_id}/authorize", response_model=TargetResponse)
def authorize_target(
    engagement_id: str,
    payload: AuthorizationCreate,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> TargetResponse:
    """Record mandatory explicit authorization acknowledgement for a target."""
    try:
        eng = repo.get_engagement(engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        ) from None

    if not payload.confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Authorization confirmation checkbox must be checked.",
        )

    auth_rec = AuthorizationRecord(
        analyst_name=payload.analyst_name.strip(),
        target_summary=eng.target_definition.normalized_url,
        authorization_basis=payload.authorization_basis,
        permitted_methods=payload.permitted_methods,
        starts_at=payload.starts_at,
        expires_at=payload.expires_at,
    )
    eng.authorization = auth_rec
    repo.save_engagement(eng)

    repo.save_audit_event(
        AuditEvent(
            engagement_id=eng.engagement_id,
            event_type=AuditEventType.AUTHORIZATION_RECORDED,
            description=f"Explicit authorization recorded by '{payload.analyst_name}' ({payload.authorization_basis}).",
            details={
                "analyst": payload.analyst_name,
                "basis": payload.authorization_basis,
                "methods": payload.permitted_methods,
            },
        )
    )

    return _to_target_response(eng)


@router.delete("/{engagement_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(
    engagement_id: str,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> None:
    """Delete an engagement and all its associated assessment data."""
    try:
        repo.delete_engagement(engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        ) from None


@router.patch("/{engagement_id}/archive", response_model=TargetResponse)
def toggle_target_archive(
    engagement_id: str,
    archived: bool = True,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> TargetResponse:
    """Archive or unarchive an engagement/target."""
    try:
        eng = repo.get_engagement(engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        ) from None

    eng.archived = archived
    eng.target_definition.archived = archived
    repo.save_engagement(eng)
    return _to_target_response(eng)


@router.post("/{engagement_id}/revoke", response_model=TargetResponse)
def revoke_authorization(
    engagement_id: str,
    reason: str = "Revoked by operator",
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> TargetResponse:
    """Explicitly revoke authorization for an engagement."""
    try:
        eng = repo.get_engagement(engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        ) from None

    if not eng.authorization:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Engagement has no authorization record to revoke.",
        )

    eng.authorization.revoked = True
    eng.authorization.revoked_at = utc_now()
    eng.authorization.revocation_reason = reason
    repo.save_engagement(eng)

    repo.save_audit_event(
        AuditEvent(
            engagement_id=engagement_id,
            event_type=AuditEventType.AUTHORIZATION_RECORDED,
            description=f"Authorization revoked by {analyst.username}: {reason}",
            details={"revoked": True, "reason": reason},
        )
    )
    return _to_target_response(eng)
