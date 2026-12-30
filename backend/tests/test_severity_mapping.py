import json

from app.services.remediation import (
    REMEDIATION_CATALOG,
    enrich_finding,
    map_text_to_category,
    normalize_severity,
)


def test_severity_normalization_handles_mobsf_and_cvss():
    assert normalize_severity("high") == ("High", 7.5)
    assert normalize_severity("warning") == ("Medium", 5.3)
    assert normalize_severity("info") == ("Info", 0.0)
    assert normalize_severity("critical", 9.8) == ("Critical", 9.8)
    assert normalize_severity("", 8.2) == ("High", 8.2)
    assert normalize_severity("", 2.5) == ("Low", 2.5)


def test_every_remediation_template_has_required_fields():
    for category, template in REMEDIATION_CATALOG.items():
        assert template.cwe_id.startswith("CWE-")
        assert "MASVS-" in template.masvs_id
        assert 0.0 <= template.default_cvss <= 10.0
        assert len(template.summary) > 15
        assert len(template.why) > 15
        assert len(template.steps) >= 2
        assert len(template.code_example) > 10
        assert template.category == category


def test_enrich_finding_maps_category_and_remediation():
    enriched = enrich_finding(
        {
            "title": "Application is debuggable",
            "description": "android:debuggable is true",
            "severity": "high",
            "file_path": "AndroidManifest.xml",
            "line_number": 4,
            "evidence": '<application android:debuggable="true">',
        }
    )
    assert enriched["category"] == "debuggable_app"
    assert enriched["severity"] == "High"
    assert enriched["cwe_id"] == "CWE-489"
    assert "MASVS-RESILIENCE-1" in enriched["masvs_id"]
    steps = json.loads(enriched["remediation_steps"])
    assert len(steps) >= 2
    assert map_text_to_category("Weak DES cipher") == "weak_crypto"
