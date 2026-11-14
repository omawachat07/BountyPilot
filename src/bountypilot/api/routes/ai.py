"""AI Analysis and Triage API routes."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from bountypilot.ai.service import AIService
from bountypilot.api.database import get_repository
from bountypilot.api.schemas.auth import UserResponse
from bountypilot.api.security import get_current_analyst, rate_limit_guard
from bountypilot.storage.repository import Repository

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/ai", tags=["AI-Assisted Analysis"], dependencies=[Depends(rate_limit_guard)]
)


class AIStatusResponse(BaseModel):
    is_available: bool
    active_provider: str
    message: str
    supported_capabilities: list[str] = Field(default_factory=list)


class AIAnalysisResponse(BaseModel):
    finding_id: str
    technical_explanation: str
    impact_analysis: str
    safe_verification_steps: list[str]
    remediation_recommendations: list[str]
    priority_assessment: str
    is_ai_generated: bool
    provider: str


class AIFalsePositiveResponse(BaseModel):
    finding_id: str
    is_likely_false_positive: bool
    confidence_score: float
    risk_factors: list[str]
    false_positive_indicators: list[str]
    missing_evidence: list[str]
    triage_verdict: str
    analyst_action_recommendation: str
    is_ai_generated: bool
    provider: str


class AIRemediationResponse(BaseModel):
    finding_id: str
    title: str
    framework_recommendations: dict[str, str]
    configuration_steps: list[str]
    safe_verification_command: str
    is_ai_generated: bool
    provider: str


class AIPriorityResponse(BaseModel):
    finding_id: str
    original_severity: str
    recommended_priority: str
    business_impact: str
    exploitability_context: str
    justification: str
    is_ai_generated: bool
    provider: str


class AIDraftSummaryRequest(BaseModel):
    program_name: str
    target_url: str
    findings_count: int = 0
    critical_count: int = 0
    high_count: int = 0


@router.get("/status", response_model=AIStatusResponse)
def get_ai_status(
    _analyst: UserResponse = Depends(get_current_analyst),
) -> AIStatusResponse:
    """Inspect whether optional AI provider is configured."""
    ai = AIService()
    msg = (
        f"Active AI Provider: {ai.active_provider}."
        if ai.is_available
        else "AI provider is not configured. Configure GEMINI_API_KEY, OPENAI_API_KEY, or ANTHROPIC_API_KEY to enable AI triage. The workbench functions completely using built-in security heuristics without AI."
    )
    return AIStatusResponse(
        is_available=ai.is_available,
        active_provider=ai.active_provider,
        message=msg,
        supported_capabilities=[
            "finding_explanation",
            "impact_analysis",
            "safe_verification_generation",
            "false_positive_triage",
            "remediation_drafting",
            "priority_scoring",
            "disclosure_report_summary",
            "owasp_llm_audit",
        ],
    )


@router.post("/analyze-finding/{finding_id}", response_model=AIAnalysisResponse)
def analyze_finding(
    finding_id: str,
    _analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> AIAnalysisResponse:
    """Run AI analysis on a specific finding for explanation, impact, and safe verification steps."""
    finding = repo.get_finding(finding_id)
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )

    ai = AIService()
    result = ai.analyze_finding(finding)
    return AIAnalysisResponse(
        finding_id=result.finding_id,
        technical_explanation=result.technical_explanation,
        impact_analysis=result.impact_analysis,
        safe_verification_steps=result.safe_verification_steps,
        remediation_recommendations=result.remediation_recommendations,
        priority_assessment=result.priority_assessment,
        is_ai_generated=result.is_ai_generated,
        provider=result.provider,
    )


@router.post("/false-positive/{finding_id}", response_model=AIFalsePositiveResponse)
def assess_finding_false_positive(
    finding_id: str,
    _analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> AIFalsePositiveResponse:
    """Assist analyst in triage by evaluating whether a finding exhibits false-positive indicators."""
    finding = repo.get_finding(finding_id)
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )

    ai = AIService()
    res = ai.assess_false_positive(finding)
    return AIFalsePositiveResponse(
        finding_id=res.finding_id,
        is_likely_false_positive=res.is_likely_false_positive,
        confidence_score=res.confidence_score,
        risk_factors=res.risk_factors,
        false_positive_indicators=res.false_positive_indicators,
        missing_evidence=res.missing_evidence,
        triage_verdict=res.triage_verdict,
        analyst_action_recommendation=res.analyst_action_recommendation,
        is_ai_generated=res.is_ai_generated,
        provider=res.provider,
    )


@router.post("/remediation/{finding_id}", response_model=AIRemediationResponse)
def get_finding_remediation(
    finding_id: str,
    _analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> AIRemediationResponse:
    """Generate multi-language code snippets and framework fixes for a finding."""
    finding = repo.get_finding(finding_id)
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )

    ai = AIService()
    res = ai.generate_remediation(finding)
    return AIRemediationResponse(
        finding_id=res.finding_id,
        title=res.title,
        framework_recommendations=res.framework_recommendations,
        configuration_steps=res.configuration_steps,
        safe_verification_command=res.safe_verification_command,
        is_ai_generated=res.is_ai_generated,
        provider=res.provider,
    )


@router.post("/priority/{finding_id}", response_model=AIPriorityResponse)
def assess_finding_priority(
    finding_id: str,
    asset_criticality: str = "high",
    _analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> AIPriorityResponse:
    """Adjust priority scoring based on real-world asset criticality and exploitability context."""
    finding = repo.get_finding(finding_id)
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )

    ai = AIService()
    res = ai.assess_priority(finding, asset_criticality=asset_criticality)
    return AIPriorityResponse(
        finding_id=res.finding_id,
        original_severity=res.original_severity,
        recommended_priority=res.recommended_priority,
        business_impact=res.business_impact,
        exploitability_context=res.exploitability_context,
        justification=res.justification,
        is_ai_generated=res.is_ai_generated,
        provider=res.provider,
    )


@router.post("/draft-report-summary", response_model=dict[str, Any])
def draft_report_summary(
    payload: AIDraftSummaryRequest,
    _analyst: UserResponse = Depends(get_current_analyst),
) -> dict[str, Any]:
    """Generate a formal responsible disclosure summary."""
    ai = AIService()
    summary = ai.draft_disclosure_report_summary(
        program_name=payload.program_name,
        target_url=payload.target_url,
        findings_count=payload.findings_count,
        critical_count=payload.critical_count,
        high_count=payload.high_count,
    )
    return {
        "summary": summary,
        "is_ai_generated": ai.is_available,
        "provider": ai.active_provider if ai.is_available else "built-in template",
    }
