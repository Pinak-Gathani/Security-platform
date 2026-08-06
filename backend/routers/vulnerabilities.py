from fastapi import APIRouter, HTTPException, Depends
from typing import List
from backend.models import CveItem, SeverityEnum
from backend.routers.auth import get_current_user

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerability Database"])

CVE_CATALOG = [
    {
        "cve_id": "CVE-2024-3094",
        "title": "XZ Utils Backdoor Remote Code Execution",
        "severity": SeverityEnum.CRITICAL,
        "cvss_score": 10.0,
        "cisa_kev": True,
        "exploit_available": True,
        "summary": "Malicious code was discovered in XZ Utils versions 5.6.0 and 5.6.1 allowing SSH authentication bypass.",
        "affected_products": ["XZ Utils 5.6.0", "XZ Utils 5.6.1", "Fedora 40", "Debian Testing"],
        "published_date": "2024-03-29"
    },
    {
        "cve_id": "CVE-2023-45853",
        "title": "Zlib Buffer Overflow Vulnerability",
        "severity": SeverityEnum.HIGH,
        "cvss_score": 8.8,
        "cisa_kev": False,
        "exploit_available": True,
        "summary": "Integer overflow in zlib zipOpenNewFileInZip4 allows remote code execution via malformed ZIP archives.",
        "affected_products": ["Zlib <= 1.3", "Minizip <= 1.3"],
        "published_date": "2023-10-14"
    },
    {
        "cve_id": "CVE-2021-44228",
        "title": "Apache Log4j2 Remote Code Execution (Log4Shell)",
        "severity": SeverityEnum.CRITICAL,
        "cvss_score": 10.0,
        "cisa_kev": True,
        "exploit_available": True,
        "summary": "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features do not protect against attacker controlled LDAP lookups.",
        "affected_products": ["Apache Log4j 2.0 - 2.14.1"],
        "published_date": "2021-12-10"
    },
    {
        "cve_id": "CVE-2023-38606",
        "title": "Apple iOS Kernel Memory Corruption Vulnerability",
        "severity": SeverityEnum.HIGH,
        "cvss_score": 7.8,
        "cisa_kev": True,
        "exploit_available": False,
        "summary": "An app may be able to modify sensitive kernel state leading to arbitrary code execution with kernel privileges.",
        "affected_products": ["iOS < 16.6", "iPadOS < 16.6", "macOS Ventura < 13.5"],
        "published_date": "2023-07-24"
    }
]

@router.get("", response_model=List[CveItem])
def search_cves(query: str = "", current_user: dict = Depends(get_current_user)):
    if not query:
        return CVE_CATALOG
    q = query.lower()
    return [c for c in CVE_CATALOG if q in c["cve_id"].lower() or q in c["title"].lower() or q in c["summary"].lower()]
