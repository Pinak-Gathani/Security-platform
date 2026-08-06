from fastapi import APIRouter, HTTPException, Depends
from typing import List
from backend.models import AssetCreate, AssetResponse, TargetTypeEnum
from backend.routers.auth import get_current_user

router = APIRouter(prefix="/assets", tags=["Asset Management"])

ASSETS_DB = [
    {
        "id": "ast-001",
        "name": "Production Web App",
        "target": "https://app.corp-securescan.internal",
        "asset_type": TargetTypeEnum.URL,
        "tags": ["Production", "Web", "Customer-Facing"],
        "owner": "AppSec Team",
        "department": "Engineering",
        "status": "Active",
        "last_scanned": "2026-08-01T14:30:00Z"
    },
    {
        "id": "ast-002",
        "name": "Core Banking Gateway",
        "target": "192.168.10.45",
        "asset_type": TargetTypeEnum.IP,
        "tags": ["PCI-DSS", "Critical", "API"],
        "owner": "Infrastructure Team",
        "department": "IT Operations",
        "status": "Active",
        "last_scanned": "2026-08-03T09:15:00Z"
    },
    {
        "id": "ast-003",
        "name": "Authentication Microservice Repo",
        "target": "https://github.com/corp/auth-service",
        "asset_type": TargetTypeEnum.REPO,
        "tags": ["SourceCode", "Python", "OAuth2"],
        "owner": "DevSecOps",
        "department": "Engineering",
        "status": "Active",
        "last_scanned": "2026-08-04T18:00:00Z"
    }
]

@router.get("", response_model=List[AssetResponse])
def list_assets(current_user: dict = Depends(get_current_user)):
    return ASSETS_DB

@router.post("", response_model=AssetResponse)
def create_asset(asset_in: AssetCreate, current_user: dict = Depends(get_current_user)):
    new_asset = {
        "id": f"ast-00{len(ASSETS_DB) + 1}",
        "name": asset_in.name,
        "target": asset_in.target,
        "asset_type": asset_in.asset_type,
        "tags": asset_in.tags,
        "owner": asset_in.owner,
        "department": asset_in.department,
        "status": "Active",
        "last_scanned": "Never"
    }
    ASSETS_DB.append(new_asset)
    return new_asset

@router.delete("/{asset_id}")
def delete_asset(asset_id: str, current_user: dict = Depends(get_current_user)):
    global ASSETS_DB
    ASSETS_DB = [a for a in ASSETS_DB if a["id"] != asset_id]
    return {"message": f"Asset {asset_id} successfully deleted"}
