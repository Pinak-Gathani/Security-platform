from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from typing import List, Optional
from backend.models import AIRiskSummary, SeverityEnum
from backend.routers.auth import get_current_user

router = APIRouter(prefix="/ai", tags=["AI Risk Analysis"])

class AIExplainRequest(BaseModel):
    vulnerability_title: str
    cve_id: Optional[str] = "N/A"
    description: str

class AIExplainResponse(BaseModel):
    explanation: str
    remediation_steps: List[str]
    cwe_code: str

@router.post("/explain", response_model=AIExplainResponse)
def explain_vulnerability(req: AIExplainRequest, current_user: dict = Depends(get_current_user)):
    return AIExplainResponse(
        explanation=f"The finding '{req.vulnerability_title}' ({req.cve_id}) indicates a security gap where an attacker can exploit improperly formatted input handling or missing access controls. In simple terms, user input is processed directly without sufficient validation.",
        remediation_steps=[
            "Sanitize and validate all incoming request parameters.",
            "Use parameterized database queries and modern frameworks with built-in protection.",
            "Implement strict Content Security Policy headers and rate limiting."
        ],
        cwe_code="CWE-89 / CWE-79"
    )
