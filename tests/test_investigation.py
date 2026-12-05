import pytest

from src.investigation import get_investigation_playbook


@pytest.mark.parametrize("rule_id", [
    "ssh_brute_force",
    "success_after_failures",
    "invalid_user_attempts"
])
def test_known_playbooks(rule_id):
    playbook = get_investigation_playbook(rule_id)

    assert playbook is not None
    assert playbook["investigation"]
    assert playbook["false_positives"]
    assert playbook["response"]


def test_unknown_rule():
    assert get_investigation_playbook("unknown_rule") is None


def test_brute_force_mitre_reference():
    playbook = get_investigation_playbook("ssh_brute_force")

    assert playbook["mitre_url"] == (
        "https://attack.mitre.org/techniques/T1110/001/"
    )


def test_success_after_failures_mitre_reference():
    playbook = get_investigation_playbook(
        "success_after_failures"
    )

    assert playbook["mitre_url"] == (
        "https://attack.mitre.org/techniques/T1078/"
    )


def test_invalid_user_mitre_reference():
    playbook = get_investigation_playbook(
        "invalid_user_attempts"
    )

    assert playbook["mitre_url"] is None