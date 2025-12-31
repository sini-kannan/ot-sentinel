import logging
from typing import List, Optional
from .models import DeviceState, DriftResult, AnalysisReport, Vulnerability

class AnalysisEngine:
    """
    Core engine for processing OT scan results.
    Handles drift detection against baselines and vulnerability assessment.
    """

    def __init__(self, baseline_db: List[DeviceState]):
        self.baseline_db = {d.ip: d for d in baseline_db}
        self.logger = logging.getLogger(__name__)

    def analyze_device(self, current_state: DeviceState) -> AnalysisReport:
        """
        Performs a full analysis of a device by comparing current state to baseline.
        """
        report = AnalysisReport(device=current_state)
        
        # 1. Detect Drift
        baseline = self.baseline_db.get(current_state.ip)
        if baseline:
            report.drifts = self._calculate_drift(baseline, current_state)
        else:
            self.logger.warning(f"No baseline found for device {current_state.ip}")

        # 2. Perform Vulnerability Lookup
        report.vulnerabilities = self._lookup_vulnerabilities(current_state)
        
        # 3. Calculate Risk Score (Heuristic-based)
        report.risk_score = self._calculate_risk(report)

        return report

    def _calculate_drift(self, baseline: DeviceState, current: DeviceState) -> List[DriftResult]:
        drifts = []
        
        # Check primary fields
        if baseline.vendor != current.vendor:
            drifts.append(DriftResult(
                ip=current.ip,
                field_name="vendor",
                expected_value=baseline.vendor,
                actual_value=current.vendor,
                severity="High"
            ))

        # Check metadata (e.g., firmware version, logic hashes)
        for key, expected_val in baseline.metadata.items():
            actual_val = current.metadata.get(key)
            if actual_val != expected_val:
                drifts.append(DriftResult(
                    ip=current.ip,
                    field_name=f"metadata.{key}",
                    expected_value=expected_val,
                    actual_value=str(actual_val),
                    severity="Medium"
                ))

        return drifts

    def _lookup_vulnerabilities(self, state: DeviceState) -> List[Vulnerability]:
        # Placeholder for real NVD API integration or local DB lookup
        # In a real tool, we would map (Vendor, Model) to CPE strings
        # E.g., cpe:2.3:o:schneider-electric:modicon_m221_firmware
        return []

    def _calculate_risk(self, report: AnalysisReport) -> float:
        score = 0.0
        # Simple heuristic: Drifts add weight, vulnerabilities add weight
        for drift in report.drifts:
            weight = {"High": 5.0, "Medium": 2.0, "Low": 1.0}.get(drift.severity, 1.0)
            score += weight
        
        for vuln in report.vulnerabilities:
            score += vuln.cvss_score
            
        return min(round(score, 1), 10.0)
