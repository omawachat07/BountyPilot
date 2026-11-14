"""Bug Bounty Program and Scope Management routes."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from bountypilot.api.database import get_repository
from bountypilot.api.routes.targets import _to_target_response
from bountypilot.api.schemas.auth import UserResponse
from bountypilot.api.schemas.targets import TargetResponse
from bountypilot.api.security import get_current_analyst, rate_limit_guard
from bountypilot.core.enums import AssessmentStatus
from bountypilot.core.exceptions import RecordNotFoundError
from bountypilot.core.models import (
    Program,
    TargetDefinition,
    classify_target_environment,
)
from bountypilot.engagements.models import Engagement
from bountypilot.scope.normalizer import normalize_target_url
from bountypilot.storage.repository import Repository

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/programs",
    tags=["Bug Bounty Programs & Scope"],
    dependencies=[Depends(rate_limit_guard)],
)


class ProgramCreate(BaseModel):
    """Schema for registering a new bug bounty or client security program."""

    name: str = Field(
        ..., min_length=2, max_length=120, description="Program name, e.g. 'Acme Bug Bounty'"
    )
    description: str = Field(
        default="", max_length=1000, description="Program scope overview or rules of engagement"
    )
    platform: str = Field(
        default="HackerOne", description="Platform: HackerOne, Bugcrowd, Intigriti, Direct, Pentest"
    )
    policy_url: str | None = Field(
        default=None, description="URL to public program brief or disclosure policy"
    )
    contact_email: str | None = Field(
        default=None, description="Security contact email or triager address"
    )


class ProgramResponse(BaseModel):
    """Program summary representation."""

    program_id: str
    name: str
    description: str
    platform: str
    policy_url: str | None = None
    contact_email: str | None = None
    created_at: datetime
    owner_id: str
    targets_count: int = 0


class ProgramDetailResponse(ProgramResponse):
    """Program detail including registered targets."""

    targets: list[TargetResponse] = Field(default_factory=list)


class ScopeImportRequest(BaseModel):
    """Raw scope definition import text."""

    scope_text: str = Field(
        ...,
        description="Newline-separated domains, wildcards (*.domain.com), CIDRs, or !exclusions",
    )
    target_name_prefix: str = Field(
        default="Imported Scope", description="Base name for created targets"
    )
    environment: str = Field(
        default="production", description="Environment mode for imported targets"
    )


class ScopeExportResponse(BaseModel):
    """Structured scope rules export."""

    program_id: str
    program_name: str
    in_scope_domains: list[str]
    wildcards: list[str]
    exclusions: list[str]
    ip_ranges: list[str]
    markdown_format: str


@router.get("", response_model=list[ProgramResponse])
def list_programs(
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> list[ProgramResponse]:
    """List all registered bug bounty programs."""
    programs = repo.list_programs(owner_id=analyst.username)
    all_engagements = repo.list_engagements(owner_id=analyst.username, include_archived=False)

    res = []
    for p in programs:
        t_count = sum(1 for e in all_engagements if e.program_id == p.program_id)
        res.append(
            ProgramResponse(
                program_id=p.program_id,
                name=p.name,
                description=p.description,
                platform=p.platform,
                policy_url=p.policy_url,
                contact_email=p.contact_email,
                created_at=p.created_at,
                owner_id=p.owner_id,
                targets_count=t_count,
            )
        )
    return res


@router.post("", response_model=ProgramResponse, status_code=status.HTTP_201_CREATED)
def create_program(
    payload: ProgramCreate,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> ProgramResponse:
    """Register a new bug bounty program or client assessment scope."""
    prog = Program(
        name=payload.name.strip(),
        description=payload.description.strip(),
        platform=payload.platform.strip(),
        policy_url=payload.policy_url.strip() if payload.policy_url else None,
        contact_email=payload.contact_email.strip() if payload.contact_email else None,
        owner_id=analyst.username,
    )
    repo.save_program(prog)
    return ProgramResponse(
        program_id=prog.program_id,
        name=prog.name,
        description=prog.description,
        platform=prog.platform,
        policy_url=prog.policy_url,
        contact_email=prog.contact_email,
        created_at=prog.created_at,
        owner_id=prog.owner_id,
        targets_count=0,
    )


@router.get("/{program_id}", response_model=ProgramDetailResponse)
def get_program(
    program_id: str,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> ProgramDetailResponse:
    """Retrieve bug bounty program and its registered targets."""
    try:
        p = repo.get_program(program_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Program '{program_id}' not found.",
        ) from None

    all_engagements = repo.list_engagements(owner_id=analyst.username, include_archived=False)
    program_targets = [e for e in all_engagements if e.program_id == p.program_id]

    return ProgramDetailResponse(
        program_id=p.program_id,
        name=p.name,
        description=p.description,
        platform=p.platform,
        policy_url=p.policy_url,
        contact_email=p.contact_email,
        created_at=p.created_at,
        owner_id=p.owner_id,
        targets_count=len(program_targets),
        targets=[_to_target_response(t) for t in program_targets],
    )


@router.delete("/{program_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_program(
    program_id: str,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> None:
    """Delete a program."""
    try:
        repo.delete_program(program_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Program '{program_id}' not found.",
        ) from None


@router.post("/{program_id}/import-scope", response_model=dict[str, Any])
def import_scope(
    program_id: str,
    payload: ScopeImportRequest,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> dict[str, Any]:
    """Parse and register multiple targets/scope rules under a program."""
    try:
        prog = repo.get_program(program_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Program '{program_id}' not found.",
        ) from None

    lines = [
        ln.strip()
        for ln in payload.scope_text.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]

    in_scope_urls: list[str] = []
    wildcards: list[str] = []
    exclusions: list[str] = []
    ip_ranges: list[str] = []

    for item in lines:
        if item.startswith("!") or item.startswith("-"):
            exclusions.append(item[1:].strip().lower())
        elif item.startswith("*."):
            wildcards.append(item.lower())
        elif "/" in item and re.match(r"^[0-9a-fA-F:\.]+\/\d+$", item):
            ip_ranges.append(item)
        else:
            in_scope_urls.append(item)

    created_targets = 0
    for target_url in in_scope_urls:
        formatted_url = target_url if target_url.startswith("http") else f"https://{target_url}"
        try:
            norm = normalize_target_url(formatted_url)
            env = classify_target_environment(norm.hostname, payload.environment)
            target_def = TargetDefinition(
                raw_target=formatted_url,
                normalized_url=norm.url,
                scheme=norm.scheme,
                hostname=norm.hostname,
                port=norm.port,
                path=norm.path,
                allow_subdomains=bool(wildcards),
                allow_private_network=(env == "local-lab"),
                allowed_ports=[norm.port],
                wildcard_patterns=wildcards,
                excluded_patterns=exclusions,
                ip_ranges=ip_ranges,
                environment=env,
            )
            eng = Engagement(
                program_id=prog.program_id,
                name=f"{payload.target_name_prefix} — {norm.hostname}",
                description=f"Imported into {prog.name} from scope document.",
                target_definition=target_def,
                status=AssessmentStatus.PENDING,
                owner_id=analyst.username,
            )
            repo.save_engagement(eng)
            created_targets += 1
        except Exception as exc:
            logger.debug("Skipping invalid imported target '%s': %s", target_url, exc)

    return {
        "program_id": prog.program_id,
        "created_targets_count": created_targets,
        "wildcard_rules_applied": len(wildcards),
        "exclusions_applied": len(exclusions),
        "ip_ranges_applied": len(ip_ranges),
    }


@router.get("/{program_id}/export-scope", response_model=ScopeExportResponse)
def export_scope(
    program_id: str,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> ScopeExportResponse:
    """Export program scope rules in structured format and Markdown."""
    try:
        prog = repo.get_program(program_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Program '{program_id}' not found.",
        ) from None

    all_engagements = repo.list_engagements(owner_id=analyst.username, include_archived=False)
    program_targets = [e for e in all_engagements if e.program_id == prog.program_id]

    domains = sorted({t.target_definition.hostname for t in program_targets})
    wildcards = sorted({w for t in program_targets for w in t.target_definition.wildcard_patterns})
    exclusions = sorted({e for t in program_targets for e in t.target_definition.excluded_patterns})
    ip_ranges = sorted({r for t in program_targets for r in t.target_definition.ip_ranges})

    md_lines = [
        f"# Scope Definition: {prog.name}",
        f"**Platform:** {prog.platform}",
        f"**Exported:** {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
        "## In-Scope Targets",
    ]
    for d in domains:
        md_lines.append(f"- `https://{d}`")
    for w in wildcards:
        md_lines.append(f"- `{w}` (Wildcard Subdomains)")
    for ip in ip_ranges:
        md_lines.append(f"- `{ip}` (CIDR Range)")

    if exclusions:
        md_lines.extend(["", "## Out of Scope / Exclusions"])
        for ex in exclusions:
            md_lines.append(f"- `!{ex}` (Strictly Forbidden)")

    return ScopeExportResponse(
        program_id=prog.program_id,
        program_name=prog.name,
        in_scope_domains=domains,
        wildcards=wildcards,
        exclusions=exclusions,
        ip_ranges=ip_ranges,
        markdown_format="\n".join(md_lines),
    )
