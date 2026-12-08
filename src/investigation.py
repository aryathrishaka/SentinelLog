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


INVESTIGATION_PLAYBOOKS.update(
{'windows_repeated_failures': {'investigation': ['Review Event ID 4625 and the '
                                                 'supporting authentication records.',
                                                 'Identify the targeted account, '
                                                 'endpoint and source IP.',
                                                 'Review logon types and the timing of '
                                                 'failed attempts.',
                                                 'Check for subsequent successful '
                                                 'authentication.',
                                                 'Correlate the activity with other '
                                                 'endpoint or network evidence.'],
                               'false_positives': ['Repeated incorrect password entry '
                                                   'by a legitimate user.',
                                                   'Outdated credentials in '
                                                   'applications or scheduled tasks.',
                                                   'Authorised security testing.',
                                                   'Shared network addresses or '
                                                   'missing source information.'],
                               'response': ['Verify the authentication activity with '
                                            'the account owner.',
                                            'Review account lockout and authentication '
                                            'policies.',
                                            'Consider restricting the source after '
                                            'validation.',
                                            'Preserve relevant authentication '
                                            'evidence.'],
                               'escalation': ['Repeated failures continue across '
                                              'multiple accounts.',
                                              'A suspicious successful logon follows '
                                              'the failures.',
                                              'The targeted account has administrative '
                                              'privileges.'],
                               'impact': 'Potential unauthorised account access '
                                         'through repeated credential guessing.',
                               'mitre_url': 'https://attack.mitre.org/techniques/T1110/001/'},
 'windows_success_after_failures': {'investigation': ['Correlate Event IDs 4625 and '
                                                      '4624.',
                                                      'Verify the account, endpoint, '
                                                      'source IP and logon type.',
                                                      'Confirm whether the successful '
                                                      'logon was expected.',
                                                      'Review related privileged logon '
                                                      'events.',
                                                      'Investigate subsequent account '
                                                      'or endpoint activity.'],
                                    'false_positives': ['A legitimate user eventually '
                                                        'entering the correct '
                                                        'password.',
                                                        'Authentication '
                                                        'troubleshooting.',
                                                        'Authorised security testing.'],
                                    'response': ['Confirm the activity with the '
                                                 'account owner.',
                                                 'Preserve authentication and related '
                                                 'endpoint evidence.',
                                                 'Consider credential reset and '
                                                 'session revocation if compromise is '
                                                 'confirmed.',
                                                 'Review access permissions and '
                                                 'authentication controls.'],
                                    'escalation': ['The account owner denies the '
                                                   'successful logon.',
                                                   'Unusual privileged or post-login '
                                                   'activity is observed.',
                                                   'Other evidence supports suspected '
                                                   'account compromise.'],
                                    'impact': 'Potential account compromise following '
                                              'repeated authentication failures.',
                                    'mitre_url': 'https://attack.mitre.org/techniques/T1078/'},
 'windows_account_created': {'investigation': ['Review Event ID 4720.',
                                               'Identify the newly created account.',
                                               'Identify the subject account '
                                               'responsible for the creation.',
                                               'Verify whether an approved '
                                               'administrative request exists.',
                                               'Review subsequent account usage and '
                                               'group membership where available.'],
                             'false_positives': ['Approved employee onboarding.',
                                                 'Routine system administration.',
                                                 'Application installation or '
                                                 'authorised account provisioning.'],
                             'response': ['Verify the account creation with the '
                                          'administrator.',
                                          "Review the new account's permissions.",
                                          'Consider disabling an unauthorised account '
                                          'after verification.',
                                          'Preserve account creation evidence.'],
                             'escalation': ['No approved reason exists for the account '
                                            'creation.',
                                            'The new account receives unexpected '
                                            'administrative privileges.',
                                            'The account is associated with suspicious '
                                            'authentication activity.'],
                             'impact': 'Potential unauthorised account creation for '
                                       'persistence or continued system access.',
                             'mitre_url': 'https://attack.mitre.org/techniques/T1136/'},
 'windows_audit_log_cleared': {'investigation': ['Review Event ID 1102.',
                                                 'Identify the endpoint and '
                                                 'responsible subject account where '
                                                 'available.',
                                                 'Check whether the log clearing was '
                                                 'authorised.',
                                                 'Review security events preceding and '
                                                 'following the clearing.',
                                                 'Check available centralised or '
                                                 'archived log copies.'],
                               'false_positives': ['Approved administrative '
                                                   'maintenance.',
                                                   'Authorised laboratory testing.',
                                                   'Documented system '
                                                   'troubleshooting.'],
                               'response': ['Preserve remaining endpoint and '
                                            'centralised evidence.',
                                            'Verify the activity with the responsible '
                                            'administrator.',
                                            'Review audit logging policies and '
                                            'retention settings.',
                                            'Escalate unauthorised log clearing.'],
                               'escalation': ['No approved maintenance activity '
                                              'explains the clearing.',
                                              'Log clearing follows suspicious '
                                              'authentication.',
                                              'Additional evidence indicates attempted '
                                              'concealment.'],
                               'impact': 'Potential loss of forensic evidence or '
                                         'concealment of previous security activity.',
                               'mitre_url': 'https://attack.mitre.org/techniques/T1070/001/'}}
)


def get_investigation_playbook(rule_id):
    return INVESTIGATION_PLAYBOOKS.get(rule_id)