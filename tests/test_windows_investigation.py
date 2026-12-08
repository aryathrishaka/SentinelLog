import pytest

from src.investigation import get_investigation_playbook
from src.windows_demo import get_windows_demo_events
from src.windows_detector import detect_windows_threats


WINDOWS_RULES = [
    "windows_repeated_failures",
    "windows_success_after_failures",
    "windows_account_created",
    "windows_audit_log_cleared"
]


@pytest.mark.parametrize("rule_id", WINDOWS_RULES)
def test_windows_playbook_exists(rule_id):
    assert get_investigation_playbook(rule_id) is not None


@pytest.mark.parametrize("rule_id", WINDOWS_RULES)
def test_windows_playbook_content(rule_id):

    playbook = get_investigation_playbook(rule_id)

    assert playbook["investigation"]
    assert playbook["false_positives"]
    assert playbook["response"]
    assert playbook["escalation"]
    assert playbook["impact"]
    assert playbook["mitre_url"].startswith(
        "https://attack.mitre.org/techniques/"
    )


def test_all_demo_alerts_have_playbooks():

    alerts = detect_windows_threats(
        get_windows_demo_events()
    )

    assert len(alerts) == 4

    for alert in alerts:

        playbook = get_investigation_playbook(
            alert["rule_id"]
        )

        assert playbook is not None

        expected_url = (
            "https://attack.mitre.org/techniques/"
            + alert["mitre_attack"].replace(".", "/")
            + "/"
        )

        assert playbook["mitre_url"] == expected_url


def test_existing_linux_playbooks_preserved():

    for rule_id in [
        "ssh_brute_force",
        "success_after_failures",
        "invalid_user_attempts"
    ]:
        assert get_investigation_playbook(rule_id) is not None
