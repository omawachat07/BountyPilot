"""JSON report generator for machine-readable assessment export."""

import json

from bountypilot.reporting.models import ReportData


def generate_json_report(data: ReportData, indent: int = 2) -> str:
    """Generate structured JSON report from assessment data."""
    report_dict = data.model_dump(mode="json")
    return json.dumps(report_dict, indent=indent, sort_keys=False)
