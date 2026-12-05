INVESTIGATION_PLAYBOOKS = {
    "ssh_brute_force": {
        "investigation": [
            "Review failed authentication events.",
            "Identify targeted user accounts.",
            "Check previous activity from the source IP.",
            "Look for subsequent successful logins."
        ],
        "false_positives": [
            "Repeated password entry mistakes.",
            "Misconfigured automated services."
        ],
        "response": [
            "Verify whether the activity is authorised.",
            "Escalate persistent suspicious activity.",
            "Consider temporary IP blocking after verification."
        ],
        "mitre_url": "https://attack.mitre.org/techniques/T1110/001/"
    },

    "success_after_failures": {
        "investigation": [
            "Review failed and successful login events.",
            "Verify the login with the account owner.",
            "Check for unusual post-login activity.",
            "Review related authentication events."
        ],
        "false_positives": [
            "Legitimate user entering an incorrect password.",
            "Authorised authentication testing."
        ],
        "response": [
            "Escalate suspected account compromise.",
            "Consider session revocation if compromise is confirmed.",
            "Review credential security and access permissions."
        ],
        "mitre_url": "https://attack.mitre.org/techniques/T1078/"
    },

    "invalid_user_attempts": {
        "investigation": [
            "Review attempted usernames.",
            "Check whether the source IP targets multiple accounts.",
            "Correlate with other authentication alerts."
        ],
        "false_positives": [
            "Incorrectly configured SSH clients.",
            "Outdated usernames in automated scripts."
        ],
        "response": [
            "Monitor continued authentication attempts.",
            "Escalate suspicious activity when supported by evidence."
        ],
        "mitre_url": None
    }
}


def get_investigation_playbook(rule_id):
    return INVESTIGATION_PLAYBOOKS.get(rule_id)