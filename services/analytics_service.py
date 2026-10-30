"""
PhishGuard AI 2.0 — Security Analytics & History Service (services/analytics_service.py)
Provides analytical aggregation, telemetry querying, and CSV reporting.
"""

import io
import csv
from typing import Dict, Any, List, Optional
from database.db import (
    get_analytics_summary,
    get_scan_history,
    get_scan_by_id,
    delete_scan_history
)


def get_dashboard_metrics() -> Dict[str, Any]:
    """Retrieve top-level statistics and trend metrics for the analytics dashboard."""
    return get_analytics_summary()


def query_scan_history(
    page: int = 1,
    per_page: int = 25,
    scan_type: Optional[str] = None,
    risk_level: Optional[str] = None,
    search_query: Optional[str] = None
) -> Dict[str, Any]:
    """Retrieve paginated scan records with total page calculation."""
    page = max(1, page)
    per_page = min(100, max(5, per_page))
    offset = (page - 1) * per_page

    items, total = get_scan_history(
        limit=per_page,
        offset=offset,
        scan_type=scan_type,
        risk_level=risk_level,
        search_query=search_query
    )

    total_pages = max(1, (total + per_page - 1) // per_page)

    return {
        "items": items,
        "total_records": total,
        "page": page,
        "per_page": per_page,
        "total_pages": total_pages
    }


def export_history_csv() -> str:
    """Generate a clean RFC 4180 CSV string of recent scan records."""
    items, _ = get_scan_history(limit=5000, offset=0)
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)

    # Header
    writer.writerow([
        "Scan ID", "UUID", "Date (UTC)", "Type", "Target",
        "Verdict", "Is Safe", "Risk Score (%)", "Confidence (%)",
        "AI Available", "AI Source", "Risk Flags Count"
    ])

    for it in items:
        writer.writerow([
            it.get("id"),
            it.get("scan_uuid"),
            it.get("created_at"),
            it.get("scan_type"),
            it.get("target"),
            it.get("verdict"),
            "Safe" if it.get("is_safe") else "Phishing/Suspicious",
            it.get("risk_score"),
            it.get("confidence"),
            "Yes" if it.get("ai_available") else "No",
            it.get("ai_source"),
            len(it.get("risk_flags", []))
        ])

    return output.getvalue()
