import json
from pathlib import Path

from dockscreen.policy import checks, jsonreport
from dockscreen.policy.finding import Finding, Verdict
from dockscreen.policy.notice import Notice, NoticeSeverity


def rendered(entries, verdict=Verdict.REFUSED):
    return json.loads(jsonreport.render(entries, verdict, "image", "img"))


def test_alerts_of_one_check_and_level_are_one_detail_in_catalog_order():
    privileged = checks.SERVICE_KEY_CHECKS["privileged"]
    entries = [Notice("added it", check=checks.CONTAINER_DEFAULTS),
               Finding("privileged is not allowed", subject="service a", check=privileged),
               Finding("privileged is not allowed", subject="service b", check=privileged),
               Finding("privileged is not allowed", subject="service b", check=privileged)]

    output = rendered(entries)

    assert [(d["code"], d["level"], d["alerts"]) for d in output["details"]] == [
        ("DKS-SVC-PRIVILEGED", "FATAL", ["service a: privileged is not allowed",
                                         "service b: privileged is not allowed"]),
        ("DKS-HRD-DEFAULTS", "INFO", ["added it"]),
    ]


def test_the_summary_counts_checks_by_level_and_the_rest_of_the_catalog_as_passed():
    entries = [Finding("x", check=checks.VOLUME), Notice("y", NoticeSeverity.WARNING, check=checks.VOLUME),
               Notice("z", check=checks.HOST_GATEWAY)]

    summary = rendered(entries)["summary"]

    assert summary == {"fatal": 1, "warn": 1, "info": 1, "skip": 0, "pass": len(checks.CATALOG) - 2}


def test_entries_without_a_check_get_the_code_of_their_kind():
    entries = [Finding("a"), Finding("b", Verdict.FAILED), Notice("c")]

    assert [d["code"] for d in rendered(entries, Verdict.FAILED)["details"]] == [
        "DKS-REFUSED", "DKS-FAILED", "DKS-NOTICE"]


def test_codes_are_unique_and_shaped_like_dockles():
    codes = [check.code for check in checks.CATALOG]

    assert len(codes) == len(set(codes))
    assert all(code.startswith("DKS-") and code == code.upper() for code in codes)


def test_every_service_check_has_a_code():
    from dockscreen.policy.rules.servicerules import SERVICE_CHECKS

    assert checks.SERVICE_KEY_CHECKS.keys() == SERVICE_CHECKS.keys()


def test_the_catalog_page_lists_every_code():
    page = (Path(__file__).parent.parent / "docs" / "checks.md").read_text()

    assert all(f"| `{check.code}` | {check.title} |" in page for check in checks.CATALOG)
