from analyzer.engine.models import DeviceState
from analyzer.engine.analyzer import AnalysisEngine

def test_drift_detection_logic():
    """
    Verifies that the engine correctly identifies differences 
    between current state and known baseline.
    """
    baseline = [
        DeviceState(
            ip="10.0.0.1",
            protocol="Modbus",
            vendor="Siemens",
            metadata={"logic_version": "1.0"}
        )
    ]
    
    current = DeviceState(
        ip="10.0.0.1",
        protocol="Modbus",
        vendor="Siemens",
        metadata={"logic_version": "1.1"} # Mismatch
    )
    
    engine = AnalysisEngine(baseline)
    report = engine.analyze_device(current)
    
    assert len(report.drifts) == 1
    assert report.drifts[0].field_name == "metadata.logic_version"
    assert report.drifts[0].expected_value == "1.0"
    assert report.drifts[0].actual_value == "1.1"

def test_no_drift_logic():
    """Ensures no drift is reported when states match."""
    device = DeviceState(ip="10.0.0.2", protocol="S7", vendor="Siemens")
    engine = AnalysisEngine([device])
    
    report = engine.analyze_device(device)
    assert len(report.drifts) == 0
