// The playbook for a suspicious sign-in. Strict JSON between the parentheses, checked by cleanPlaybook in
// js/validation.js. "sameAs" shares the answer with a step of another playbook, so it is not asked twice.
// "branches" in an outcome replaces its list of checks while that step is on the path.
totaltriageData('playbook-identity-suspicious-signin', {
  "schemaVersion": 1,
  "playbooks": [
    {
      "id": "identity.suspicious-signin",
      "title": "Suspicious sign-in",
      "about": "Impossible travel, an unfamiliar place or device, a password spray, unexpected MFA prompts, or a stolen session.",
      "version": 4,
      "reviewed": "2026-12-31",
      "match": {
        "words": [
          "sign-in", "sign-ins", "signin", "signins", "sign in", "signed in", "login", "logins", "logon", "logons", "logged in",
          "impossible travel", "atypical travel", "unfamiliar", "unfamiliar location", "new country", "new location", "anonymous IP",
          "MFA", "multi-factor", "multifactor", "authenticator", "password spray", "brute force", "credential stuffing", "leaked credentials",
          "anomalous token", "session token", "token theft", "token replay", "session hijack", "session hijacking", "AiTM", "adversary in the middle", "attacker in the middle", "risky user"
        ],
        "entities": ["user", "ip"]
      },
      "sources": [
        "https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account",
        "https://learn.microsoft.com/en-us/security/operations/token-theft-playbook",
        "https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-password-spray",
        "https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access",
        "https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-log-activity-details",
        "https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-risks",
        "https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes",
        "https://attack.mitre.org/techniques/T1557/",
        "https://attack.mitre.org/techniques/T1539/",
        "https://attack.mitre.org/techniques/T1110/003/",
        "https://attack.mitre.org/techniques/T1621/",
        "https://www.priv.gc.ca/en/privacy-topics/privacy-for-businesses/privacy-breaches-at-your-business/gd_pb_201810/",
        "https://www.legisquebec.gouv.qc.ca/en/document/cs/p-39.1"
      ],
      "start": "trigger",
      "steps": {
        "trigger": {
          "level": 1,
          "sameAs": "generic.alert/trigger",
          "title": "What made it fire",
          "ask": "What exactly made this rule fire?",
          "why": "\"Suspicious sign-in\" can mean a new country, a new device, a risk score, or a list of bad addresses. Each one needs a different check.",
          "how": [
            "Open the rule. Which condition matched: place, travel time, device, address reputation, number of failures, or a risk score?",
            "Find the raw sign-in event. Write down the user, address, app, client, device, and time in UTC.",
            "For a travel alert, find both sign-ins. The older one can be the bad one.",
            "Add the user and every address under Entities."
          ],
          "traps": [
            "The title says \"impossible travel\", but the rule only compared two addresses. Nobody has to have travelled.",
            "Some products score a sign-in hours later. The alert time is not the sign-in time."
          ],
          "fields": ["alertTitle", "alertSource", "alertTime", "behavior", "logic", "rawEvent", "entities"],
          "answers": [
            { "id": "known", "label": "I can say which event and which condition matched", "go": "ongoing", "finding": "The sign-in event and the rule condition that matched are identified." },
            { "id": "partly", "label": "I have the event, but the rule logic is hidden", "go": "ongoing", "finding": "The sign-in event is identified. The rule logic is not visible, so why it matched is inferred.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "ongoing", "gap": "What made the rule fire is unknown. Ask whoever owns the rule for its logic and the raw event." }
          ]
        },
        "ongoing": {
          "level": 1,
          "sameAs": "generic.alert/ongoing",
          "title": "Still happening?",
          "ask": "Is it still happening, or has it been stopped?",
          "why": "Someone who is in the account now can read mail, add a way back, and write to colleagues while you investigate.",
          "how": [
            "Look for newer activity from the same address or session: sign-ins, mail, files, and admin changes.",
            "Check whether a tool or a colleague already blocked the account or ended its sessions, and when.",
            "Compare the time of that action with the last suspicious event."
          ],
          "traps": [
            "\"Remediated\" can mean that the user passed another MFA prompt. That can be the attacker, if they control the session.",
            "A password reset alone does not end every session that is already open."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.signin.overview", "label": "A user's sign-ins", "use": ["user"], "lookFor": "Sign-ins or token use from the suspicious address that are newer than the alert." }
          ],
          "answers": [
            { "id": "active", "label": "Yes, it is happening now", "go": "stakes", "finding": "The suspicious activity was still in progress at the time of the check.", "urgent": ["active"] },
            { "id": "blocked", "label": "It was blocked before it took effect", "go": "stakes", "finding": "A control blocked the sign-in before it took effect." },
            { "id": "stopped", "label": "It happened and has stopped, or was remediated", "go": "stakes", "finding": "The sign-in took place, and the activity has stopped or was remediated." },
            { "id": "unknown", "label": "Can't tell", "go": "stakes", "gap": "Whether the activity is still in progress is unknown. Treat it as in progress until a source shows otherwise." }
          ]
        },
        "stakes": {
          "level": 1,
          "sameAs": "generic.alert/stakes",
          "title": "What is at stake",
          "ask": "Does the account give access to something that cannot wait?",
          "why": "An attacker in an administrator's account can change the whole environment in minutes. That needs an escalation before the investigation is finished.",
          "how": [
            "Look up the roles and groups of the account, also roles it can activate for a limited time.",
            "Check what it can reach without a role: shared mailboxes, finance or HR files, customer data, and automation.",
            "If more than one answer applies, pick the most serious one and tick the others under Urgent."
          ],
          "traps": [
            "The job title does not show the access. An assistant can have full access to a director's mailbox.",
            "A service account with no person behind it has nobody who notices."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.account.changes", "label": "MFA, password, and role changes", "use": ["user"], "lookFor": "Roles that were given to the account recently." }
          ],
          "answers": [
            { "id": "ransomware", "label": "Ransomware signs", "go": "success", "finding": "Signs of ransomware are present.", "urgent": ["ransomware"] },
            { "id": "privileged", "label": "A privileged account or a critical system", "go": "success", "finding": "The account is privileged, or a critical system is involved.", "urgent": ["privileged"] },
            { "id": "sensitive", "label": "Sensitive data was accessed", "go": "success", "finding": "Sensitive data was accessed.", "urgent": ["sensitive"] },
            { "id": "none", "label": "I checked, and none of these", "go": "success", "finding": "No privileged account, critical system, ransomware sign, or sensitive data is involved." },
            { "id": "unknown", "label": "Can't tell", "go": "success", "gap": "The access of the account is unknown. Ask the identity team." }
          ]
        },
        "success": {
          "level": 1,
          "title": "Did it succeed?",
          "ask": "Did the sign-in succeed?",
          "why": "A blocked attempt is a different case from someone being in the account.",
          "how": [
            "Read the result in the raw sign-in event, not in the alert.",
            "Read all events of the same attempt. One sign-in often writes several: password, MFA, then the result.",
            "If the alert covers several sign-ins, answer for the most serious one."
          ],
          "traps": [
            "A failure code can also mean that the password was right and MFA stopped it. That is a leaked password, not a harmless failure.",
            "An interrupted entry before a success is often a normal part of signing in."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.signin.overview", "label": "A user's sign-ins, last 7 days", "use": ["user"], "lookFor": "The result of the sign-in in the alert, and any success from the same address." }
          ],
          "vendor": [
            "Microsoft Entra ID: 50126 is a wrong user name or password. 50074 means the MFA challenge was not passed. 50076 means MFA is needed, and is often followed by a success.",
            "Microsoft Entra ID: 53003 is a block by Conditional Access. 50053 is a locked account, or a block because of a malicious address: read the failure reason."
          ],
          "answers": [
            { "id": "yes", "label": "Yes", "go": "statement", "finding": "The sign-in succeeded." },
            { "id": "no", "label": "No", "go": "failure", "finding": "The sign-in did not succeed." },
            { "id": "unknown", "label": "Can't tell", "go": "other-sources", "gap": "The result of the sign-in is unknown." }
          ]
        },
        "failure": {
          "level": 1,
          "title": "Why it failed",
          "ask": "What stopped it?",
          "why": "If the password was right, someone knows it. The account needs a new password even though nobody got in.",
          "how": [
            "Read the failure reason, not only the code. Look for a password step that passed.",
            "Ask whether the user got MFA prompts they did not start. Count them."
          ],
          "traps": [
            "A locked account hides the result. The attacker may have had the right password on the last try.",
            "Many prompts in a row are an attack of their own: the attacker hopes that the user gives in."
          ],
          "vendor": [
            "ATT&CK: repeated MFA prompts are T1621, Multi-Factor Authentication Request Generation."
          ],
          "answers": [
            { "id": "password-right", "label": "The password was right, and MFA or a policy stopped it", "go": "spray", "finding": "The password was accepted, and MFA or an access policy stopped the sign-in. Unless the user did this, treat the password as leaked." },
            { "id": "password-wrong", "label": "The password was wrong, or the account does not exist", "go": "spray", "finding": "The sign-in failed because of a wrong password or an unknown account name." },
            { "id": "account-state", "label": "The account was locked, disabled, or expired", "go": "spray", "finding": "The state of the account stopped the sign-in. This does not show whether the password was right." },
            { "id": "unknown", "label": "Can't tell", "go": "spray", "gap": "Why the sign-in failed is unknown. The password may have been right, so a reset is the safe choice." }
          ]
        },
        "spray": {
          "level": 1,
          "title": "One account or many?",
          "ask": "Did the same source try other accounts too?",
          "why": "One address that tries many accounts is a password spray. Then this alert is one line of a larger attack, and another account may have been opened.",
          "how": [
            "Search failed sign-ins of all users for the same address, client, and time.",
            "Look for a regular interval, one or two tries for each account, or names in alphabetical order.",
            "Widen the search to the network of the address. Sprays change addresses."
          ],
          "traps": [
            "An office or VPN address also shows many users with failures. Compare the number with a normal day.",
            "A slow spray stays below the lockout limit, so there may be no other alert."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.signin.failures", "label": "Failed sign-ins by address and user", "use": ["ip"], "lookFor": "One source with failures for many accounts." },
            { "app": "totalhunt", "recipe": "identity.signin.by-ip", "label": "Every account seen from an address", "use": ["ip"], "lookFor": "Any account that succeeded from this source." }
          ],
          "vendor": [
            "Microsoft Entra ID Protection reports a password spray only after a password was found to be right. A failed spray gives no such alert.",
            "ATT&CK: T1110.003, Password Spraying."
          ],
          "coverage": "The search covered failed sign-ins of all users for the whole time of the attempts",
          "answers": [
            { "id": "many", "label": "Yes, many accounts", "go": "later", "finding": "The same source tried many accounts, which fits a password spray." },
            { "id": "one", "label": "No, only this account", "go": "later", "finding": "No attempts on other accounts from the same source were found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "later", "gap": "Whether other accounts were tried could not be checked." }
          ]
        },
        "later": {
          "level": 1,
          "title": "Success after the failure?",
          "ask": "Did a sign-in from this source succeed later, on any account?",
          "why": "The alert stops at the failure. The attacker does not.",
          "how": [
            "Search successful sign-ins from the same address and network, for all users, up to now.",
            "Search this account for a success from any other new address after the first failure.",
            "Include old mail protocols and apps that do not ask for MFA."
          ],
          "traps": [
            "A success one second after many failures can be the test of a guessed password.",
            "Searching this user only misses the account that was opened."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.signin.by-ip", "label": "Every account seen from an address", "use": ["ip"], "lookFor": "Successful sign-ins, first on the accounts that were tried." }
          ],
          "coverage": "The search covered successful sign-ins of all users, from the first attempt until now",
          "answers": [
            { "id": "yes", "label": "Yes, from this source or another unknown one", "go": "statement", "finding": "A sign-in from an unknown source succeeded after the failed attempts. The rest of this case is about that sign-in.", "urgent": ["active"] },
            { "id": "own", "label": "Only the user, from their usual device and address", "go": "attempt", "finding": "The only later success is the user's own sign-in, from the usual device and address." },
            { "id": "none", "label": "No success found", "go": "attempt", "finding": "No later success from this source, or from another unknown one, was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "attempt", "gap": "Later successful sign-ins could not be checked, so the account may have been opened after the alert." }
          ]
        },
        "attempt": {
          "level": 1,
          "title": "Who made the attempt?",
          "ask": "Did the user, or one of their devices, cause the failed attempts?",
          "why": "Old passwords saved on a phone cause many of these alerts. Someone else with the right password is a leak.",
          "how": [
            "Ask by phone or in person: were you signing in at this time, from this place, to this app?",
            "Ask about a recent password change, a new phone, or a prompt they refused.",
            "Compare the client and device with the ones the user normally has."
          ],
          "traps": [
            "\"I sometimes mistype it\" does not explain attempts from another country.",
            "A failure on the user's own device can still come from malware on it."
          ],
          "answers": [
            { "id": "user", "label": "Yes, confirmed: the user or a known device", "go": "outcome:benign", "finding": "The user, or a known device with an old password, caused the attempts. This was confirmed for the exact time and app." },
            { "id": "stranger", "label": "No, someone else did, and did not get in", "go": "outcome:malicious", "finding": "Someone else made the attempts, and nobody got in." },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:inconclusive", "gap": "Who made the attempts is unknown." }
          ]
        },
        "other-sources": {
          "level": 1,
          "title": "What other sources show",
          "ask": "Do other sources show this account in use from that address after the sign-in?",
          "why": "Missing sign-in logs do not end the case. Mail, file, VPN, and cloud logs also show who was active and from where.",
          "how": [
            "Search mailbox, file, VPN, proxy, and cloud logs for the user and the address.",
            "Ask the identity team or the provider for the missing sign-in event, before it expires.",
            "Write down which sources you searched, and for which time range."
          ],
          "traps": [
            "Not all of these logs record the address of the client. Check that this one does."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "search.any.keyword", "label": "Where a value appears, across every table", "use": ["ip", "user"], "lookFor": "Actions of the user from the suspicious address." }
          ],
          "coverage": "At least one source that records the client address covers this user at this time",
          "answers": [
            { "id": "active", "label": "Yes, so the sign-in succeeded", "go": "statement", "finding": "Other sources show the account in use from the suspicious address, so the sign-in succeeded." },
            { "id": "none", "label": "No activity found", "go": "statement", "finding": "Other sources show no use of the account from the suspicious address.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "statement", "gap": "No other source could show whether the account was used. Continue as if the sign-in succeeded." }
          ]
        },
        "statement": {
          "level": 1,
          "sameAs": "generic.alert/statement",
          "title": "Testable statement",
          "record": false,
          "ask": "Can you state what happened in a way that can be tested?",
          "why": "From here on you look for evidence. Writing down both explanations first stops you from collecting only what fits one.",
          "how": [
            "Write: the rule fired because this user signed in to this app from this address at this time, and that was unusual because of this.",
            "If malicious, expect some of these: a hosting or VPN address, an existing session in a new place, a new MFA method, a new inbox rule, mail read in bulk.",
            "If harmless, expect: a known device, the same address on other days or for colleagues, normal work after the sign-in, and a user who can describe it."
          ],
          "traps": [
            "\"The user was hacked\" cannot be tested. \"Someone else used the session from this address\" can."
          ],
          "fields": ["statement", "ifMalicious", "ifBenign"],
          "answers": [
            { "id": "written", "label": "Yes, it is written down", "go": "mfa", "finding": "A testable statement was written, with the evidence expected for each explanation." },
            { "id": "unknown", "label": "Can't tell", "go": "mfa", "gap": "The evidence did not allow a testable statement yet. Come back to it after the next checks." }
          ]
        },
        "mfa": {
          "level": 1,
          "title": "How MFA was satisfied",
          "ask": "How was MFA satisfied?",
          "why": "MFA being satisfied does not clear the sign-in. An existing session that appears in a new place points to a stolen token.",
          "how": [
            "Open the authentication details. Was there a new prompt, and which method answered it?",
            "If the log says that an earlier claim or token satisfied it, find the sign-in where the prompt was answered. Compare address and device.",
            "For a new prompt, check whether the method was added recently."
          ],
          "traps": [
            "A fake sign-in page can pass the user's real password and MFA code on, and keep the session. The log then shows a normal, successful prompt.",
            "Users approve prompts out of habit, or to make them stop.",
            "\"MFA satisfied\" in an alert often only means that no new prompt was needed."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.session.activity", "label": "Everything done in one session", "use": ["user"], "lookFor": "One session that changes its address, device, or browser." },
            { "app": "totalhunt", "recipe": "identity.account.changes", "label": "MFA, password, and role changes", "use": ["user"], "lookFor": "An MFA method that was added shortly before or after this sign-in." }
          ],
          "vendor": [
            "Microsoft Entra ID: the Authentication details tab can be wrong at first, and show \"satisfied by claim in the token\" before the data is complete. Look again later.",
            "Passkeys and FIDO2 keys are bound to the real site, so a fake page cannot pass them on. A session stolen from the device still works.",
            "ATT&CK: T1557 Adversary-in-the-Middle, T1539 Steal Web Session Cookie."
          ],
          "answers": [
            { "id": "prompt", "label": "A new prompt: code, call, or app approval", "go": "baseline", "finding": "MFA was satisfied by a new prompt. This does not rule out a fake sign-in page or a prompt approved by mistake." },
            { "id": "resistant", "label": "A passkey or security key", "go": "baseline", "finding": "MFA was satisfied by a passkey or security key, which a fake sign-in page cannot pass on." },
            { "id": "token", "label": "An existing session or token, without a new prompt", "go": "baseline", "finding": "An existing session or token satisfied MFA, so the user was not asked again." },
            { "id": "none", "label": "MFA was not required", "go": "baseline", "finding": "The sign-in did not require MFA, so the password alone was enough." },
            { "id": "unknown", "label": "Can't tell", "go": "baseline", "gap": "How MFA was satisfied is unknown, so a stolen session cannot be ruled out." }
          ]
        },
        "baseline": {
          "level": 1,
          "title": "Normal for this user?",
          "ask": "Are the address, device, app, and client normal for this user?",
          "why": "VPN exits, mobile carriers, and travel are the common harmless causes. They leave traces that you can check.",
          "how": [
            "Compare with the last 30 days: address and its owner, country, device, app, browser, and working hours.",
            "Look up who owns the address: a mobile carrier, an office, a VPN provider, or a hosting company.",
            "Check whether colleagues use the same address, and whether the device is managed by your organization.",
            "For travel, compare both sign-ins. The same device in both points to a VPN or a phone network."
          ],
          "traps": [
            "The place of an address is an estimate. VPN and mobile addresses are often listed far from the user.",
            "A device or browser name is only what the client claims. Attackers copy it.",
            "A clean reputation does not make the address harmless. Attackers rent addresses close to their target."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.signin.baseline", "label": "A user's usual sign-ins, against the alert window", "use": ["user"], "lookFor": "An address, device, app, or client that appears only in the alert window." },
            { "app": "totalosint", "label": "Look up the address", "use": ["ip"], "lookFor": "The owner and type of the address: hosting, VPN, mobile, or home." }
          ],
          "coverage": "The sign-in logs hold about 30 days for this user",
          "answers": [
            { "id": "normal", "label": "Yes, all of it was seen before", "go": "history", "finding": "The address, device, app, and client were all seen before for this user." },
            { "id": "explained", "label": "Partly new, and the logs show a harmless cause", "go": "history", "finding": "Part of the sign-in is new, and the logs show a harmless cause, such as a known VPN, a mobile carrier, or travel." },
            { "id": "unusual", "label": "No, important parts were never seen before", "go": "history", "finding": "Important parts of the sign-in were not seen before for this user.", "absence": true },
            { "id": "wrong-data", "label": "The alert is wrong: the place or device was read incorrectly", "go": "outcome:false-positive", "finding": "The place or device in the alert is wrong, and the raw event shows a normal sign-in." },
            { "id": "unknown", "label": "Can't tell", "go": "history", "gap": "There was no sign-in history to compare with." }
          ]
        },
        "history": {
          "level": 1,
          "sameAs": "generic.alert/history",
          "title": "Seen before?",
          "ask": "Has this fired before for the same user, address, or device?",
          "why": "A user who travels every month looks the same as last time. A stolen account does not. Tickets may also hold a documented change that explains it.",
          "how": [
            "Search the SIEM and SOAR for earlier alerts and escalations on the user and the address.",
            "Search tickets and change records: travel, a new phone, a new VPN, or a migration.",
            "Search the mail logs for a phishing message to this user in the days before.",
            "Read on what evidence the earlier case was closed."
          ],
          "traps": [
            "An earlier \"benign, user travels\" may have been a guess. Check that it was confirmed.",
            "Several earlier alerts can be the same attacker, closed one at a time."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["user", "email"], "lookFor": "A message with a link, shortly before the first suspicious sign-in." }
          ],
          "coverage": "The search covered the SIEM or SOAR and the ticket system, for at least the last 30 days",
          "answers": [
            { "id": "same", "label": "Yes, and the old conclusion was well founded and fits this case", "go": "user", "finding": "The same alert was seen before for this user. The earlier conclusion was based on evidence and fits this case." },
            { "id": "doubtful", "label": "Yes, but the old conclusion is weak or does not fit", "go": "user", "finding": "The same alert was seen before, but the earlier conclusion is not well supported or does not fit this case." },
            { "id": "none", "label": "Nothing found", "go": "user", "finding": "No earlier alert or case was found for this user or address.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "user", "gap": "Past alerts and tickets could not be searched." }
          ]
        },
        "user": {
          "level": 1,
          "title": "Ask the user",
          "ask": "Did the user confirm exactly this sign-in?",
          "why": "The user knows best where they were. But an attacker in the account can answer for them.",
          "how": [
            "Call a number from the company directory, or ask in person. Do not use the mail or chat of this account.",
            "Ask open questions first: where were you at this time, on which device, in which app?",
            "Ask how they reached the sign-in page. A link in a message is a warning sign.",
            "Ask about MFA prompts they did not expect.",
            "Write down who you spoke to, how, and when."
          ],
          "traps": [
            "\"Yes, that was me\" to a vague question is not a confirmation. Ask about the exact time, place, and app.",
            "The user can be right and still be a victim: they signed in on a fake page, and the attacker took the session.",
            "A phone number from the user's own profile or mail signature may have been changed by the attacker."
          ],
          "answers": [
            { "id": "confirmed", "label": "Yes: time, place, and app all fit, and no link was involved", "go": "outcome:benign", "finding": "The user confirmed the exact time, place, and app through a channel that the account does not control, and did not use a link from a message." },
            { "id": "authorized", "label": "Not the user, but the owner of a test, a tool, or a shared account confirmed it", "go": "outcome:benign", "finding": "Someone other than the user made the sign-in, and the person responsible for it confirmed that it is authorized." },
            { "id": "denied", "label": "No, it was not them, or they used a link from a message", "go": "persistence", "finding": "The user did not make this sign-in, or gave their sign-in to a page that was opened from a message.", "urgent": ["active"] },
            { "id": "vague", "label": "They say yes, but the details do not fit", "go": "persistence", "finding": "The user claimed the sign-in, but the details do not fit, so it is not confirmed.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "persistence", "gap": "The user could not be reached through a safe channel." }
          ]
        },
        "persistence": {
          "level": 2,
          "title": "Ways to come back",
          "ask": "Was anything added to the account that lets someone back in?",
          "why": "Attackers often add their own way in within minutes. It survives a password reset.",
          "how": [
            "Search the audit logs from the first suspicious sign-in on: MFA methods, devices, app passwords, app consents, roles, and recovery details.",
            "Read the mailbox settings: forwarding, inbox rules (hidden ones too), and delegates.",
            "Ask the user about each change. Do they know this phone, this device, this app?",
            "Export every finding before anyone removes it."
          ],
          "traps": [
            "A rule named \".\" or \"..\", or one that moves mail to RSS Feeds or Archive, hides replies from the user.",
            "A real app that the user consented to under pressure is still the attacker's way in.",
            "Finding one change does not mean that you found all of them."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.account.changes", "label": "MFA, password, and role changes", "use": ["user"], "lookFor": "Anything added after the first suspicious sign-in." },
            { "app": "totalhunt", "recipe": "identity.app.consent", "label": "App consents and new app credentials", "use": ["user"], "lookFor": "Apps that nobody recognizes, above all with access to mail or files." },
            { "app": "totalhunt", "recipe": "email.mailbox.rules", "label": "Inbox rules and forwarding", "use": ["user"], "lookFor": "Rules that delete, move, or forward mail." }
          ],
          "vendor": [
            "Microsoft 365: app passwords are not revoked by a password reset. Delete them separately.",
            "Exchange Online: Get-InboxRule shows hidden rules only with -IncludeHidden."
          ],
          "coverage": "The audit logs cover MFA, devices, consents, roles, and mailbox settings since the first suspicious sign-in",
          "answers": [
            { "id": "attacker", "label": "Yes, and the user does not know it", "go": "activity", "finding": "A way back into the account was added, and the user does not know it.", "urgent": ["active"] },
            { "id": "known", "label": "There are changes, and all are explained", "go": "activity", "finding": "Changes to the account were found, and each one is explained." },
            { "id": "none", "label": "No changes found", "go": "activity", "finding": "No new MFA method, device, app password, consent, role, inbox rule, or forwarding was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "activity", "gap": "Changes to the account could not be checked, so a way back may exist." }
          ]
        },
        "activity": {
          "level": 2,
          "title": "What was done",
          "ask": "What was done in the session?",
          "why": "It shows the goal: mail for payment fraud, files for theft, or the account as a base for the next victim.",
          "how": [
            "Follow the session or the address through mail, files, chat, and admin logs, from the sign-in until it ended.",
            "Mail: what was searched, opened, sent, and deleted? Look for invoices, payments, and passwords.",
            "Look for messages from this account to colleagues or partners that the user did not write.",
            "If you see false invoices or changed bank details, call the finance team now, before the next step. The payment fraud playbook has the steps for the bank.",
            "Add the important events to the timeline, in UTC."
          ],
          "traps": [
            "Sent messages may be deleted from the mailbox. Use the message trace, not only the Sent folder.",
            "The user and the attacker can be active at the same time. Separate them by address and session."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.session.activity", "label": "Everything done in one session", "use": ["user"], "lookFor": "Searches, bulk reads, downloads, and admin actions." },
            { "app": "totalhunt", "recipe": "email.mailbox.access", "label": "Mailbox items accessed or sent", "use": ["user"], "lookFor": "Items that were opened from the suspicious address." },
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["user", "email"], "lookFor": "Messages from this account that the user did not send." }
          ],
          "coverage": "Mail, file, and admin logs cover this user for the whole session",
          "answers": [
            { "id": "harmful", "label": "Messages sent, settings changed, or admin actions", "go": "others", "finding": "The session was used to send messages, change settings, or act as an administrator.", "urgent": ["active"] },
            { "id": "data", "label": "Sensitive mail or files were opened or downloaded", "go": "others", "finding": "Sensitive mail or files were opened or downloaded in the session.", "urgent": ["sensitive"] },
            { "id": "ordinary", "label": "Only what this user normally does", "go": "others", "finding": "The session shows only what this user normally does." },
            { "id": "none", "label": "Nothing after the sign-in was found", "go": "others", "finding": "No activity after the sign-in was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "others", "gap": "What was done in the session could not be checked." }
          ]
        },
        "others": {
          "level": 2,
          "title": "Other accounts",
          "ask": "Do other accounts show the same address, client, or pattern?",
          "why": "Attackers rarely try one account. The others may have no alert.",
          "how": [
            "Search sign-ins of all users for the address, its network, and the same unusual client.",
            "If a phishing message was involved, check everyone who received it and who clicked.",
            "Check accounts that got a message from this one after the first suspicious sign-in.",
            "Add every affected user under Entities."
          ],
          "traps": [
            "Many users on one address can be an office, a VPN, or a mobile network. Ask who owns it.",
            "Attackers change the address for each victim. Search for the pattern too."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.signin.by-ip", "label": "Every account seen from an address", "use": ["ip"], "lookFor": "Accounts that have no reason to share this address." },
            { "app": "totalhunt", "recipe": "email.url.clicks", "label": "Who clicked a URL", "use": ["domain"], "lookFor": "Users who opened the same link." }
          ],
          "coverage": "The search covered sign-ins of all users, since the first suspicious sign-in",
          "answers": [
            { "id": "more", "label": "Yes, other accounts show signs of an attack", "go": "verdict", "finding": "Other accounts show the same signs of an attack.", "urgent": ["active"] },
            { "id": "shared", "label": "Yes, and it is a shared office, VPN, or mobile address", "go": "verdict", "finding": "Other accounts use the same address, and it belongs to a known office, VPN, or mobile network." },
            { "id": "none", "label": "No others found", "go": "verdict", "finding": "No other account with the same address, client, or pattern was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "verdict", "gap": "Whether other accounts are affected could not be checked." }
          ]
        },
        "verdict": {
          "level": 2,
          "title": "What the evidence supports",
          "record": false,
          "ask": "Read your statement again. What does the evidence support?",
          "why": "Decide on what you saw. One strong fact, such as an MFA method the user does not know, outweighs several weak ones.",
          "how": [
            "Compare the evidence with both lists: what you expected if malicious, and if harmless.",
            "Look at the gaps. Could one of them change the answer?",
            "If someone else was in the account, continue with level 3. Contain now, do not wait for it."
          ],
          "traps": [
            "No harm found is not the same as no attacker. They may be waiting.",
            "\"Probably a VPN\" is a guess until someone shows which VPN."
          ],
          "answers": [
            { "id": "malicious", "label": "Someone else was in the account", "go": "entry", "finding": "The evidence supports that someone else used the account.", "urgent": ["active"] },
            { "id": "benign", "label": "The sign-in is unusual, but authorized and confirmed", "go": "outcome:benign", "finding": "The evidence supports an unusual but authorized sign-in." },
            { "id": "false", "label": "The rule matched something it should not", "go": "outcome:false-positive", "finding": "The evidence shows that the rule matched a normal sign-in." },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:inconclusive", "gap": "The evidence does not separate the possible explanations." }
          ]
        },
        "entry": {
          "level": 3,
          "title": "How they got in",
          "ask": "How did they get the password or the session?",
          "why": "The way in decides the fix. A new password does not help if malware on the laptop steals the next one.",
          "how": [
            "Work back from the first bad sign-in, not from the alert.",
            "Fake sign-in page: look for a message with a link and a click, minutes before that sign-in.",
            "Reused or guessed password: look for failures before it, and ask whether the password is used elsewhere.",
            "Malware on a device: check the user's computers, private ones too, for alerts and unknown downloads.",
            "App consent: look for a new app with access to mail or files, and no strange sign-in at all."
          ],
          "traps": [
            "The first bad sign-in you can see may only be the oldest one that the logs still hold.",
            "A stolen session needs no failed sign-ins and no new prompt."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.url.clicks", "label": "Who clicked a URL", "use": ["user", "domain"], "lookFor": "A click shortly before the first bad sign-in." },
            { "app": "totalhunt", "recipe": "identity.signin.failures", "label": "Failed sign-ins by address and user", "use": ["user"], "lookFor": "Failures before the first success." }
          ],
          "vendor": [
            "ATT&CK: T1557 Adversary-in-the-Middle, T1539 Steal Web Session Cookie, T1110.003 Password Spraying."
          ],
          "answers": [
            { "id": "page", "label": "A fake sign-in page", "go": "tokens", "finding": "Evidence shows that the user signed in on a fake page, which passed on the sign-in." },
            { "id": "password", "label": "A guessed, reused, or leaked password", "go": "tokens", "finding": "Evidence shows that the attacker had or guessed the password." },
            { "id": "device", "label": "Malware on a device", "go": "tokens", "finding": "Evidence shows that malware on a device took the password or the session. The device needs its own investigation." },
            { "id": "consent", "label": "An app that the user consented to", "go": "tokens", "finding": "Evidence shows that an app got access through the user's consent." },
            { "id": "likely", "label": "There is a likely way, but no evidence", "go": "tokens", "finding": "There is a likely way in, but no direct evidence.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "tokens", "gap": "How the attacker got in is unknown, so the way in may still be open." }
          ]
        },
        "tokens": {
          "level": 3,
          "title": "Background and app sign-ins",
          "ask": "Did background sign-ins or app identities use the attacker's access?",
          "why": "Stolen tokens are renewed in the background, and apps sign in without a user. Both are in other logs than normal sign-ins.",
          "how": [
            "Search the non-interactive sign-ins of the user for the bad addresses and for new ones.",
            "Search sign-ins of service principals and apps that this user owns or consented to.",
            "Look for new secrets or certificates on apps that the user can manage."
          ],
          "traps": [
            "Many searches read interactive sign-ins only. Check which log your query uses.",
            "Background sign-ins from cloud provider addresses can be normal. Compare with the time before the attack."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.signin.by-ip", "label": "Every account seen from an address", "use": ["ip"], "lookFor": "Background sign-ins and apps, not only users." },
            { "app": "totalhunt", "recipe": "identity.app.consent", "label": "App consents and new app credentials", "use": ["user"], "lookFor": "A new secret or certificate on an existing app." }
          ],
          "vendor": [
            "Microsoft Entra ID keeps interactive, non-interactive, service principal, and managed identity sign-ins in four separate logs."
          ],
          "coverage": "Non-interactive and app sign-in logs were searched, not only interactive ones",
          "answers": [
            { "id": "found", "label": "Yes", "go": "data", "finding": "Background sign-ins or app identities used the attacker's access.", "urgent": ["active"] },
            { "id": "none", "label": "None found", "go": "data", "finding": "No background or app sign-in with the attacker's access was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "data", "gap": "Background and app sign-ins could not be checked, so access may continue without a visible sign-in." }
          ]
        },
        "data": {
          "level": 3,
          "title": "Data accessed",
          "ask": "Which data did they reach, and does legal or privacy need to know?",
          "why": "Reporting duties can start when you learn of it, not when the case is closed. Legal decides, and needs facts from you.",
          "how": [
            "List the mail, files, chats, and apps that were opened, copied, or sent, with times and counts.",
            "List what the account could reach, also shared mailboxes and other people's files.",
            "Note whether it holds personal, health, payment, or customer data."
          ],
          "traps": [
            "\"Could reach\" and \"opened\" are different facts. Write down which one you know.",
            "A mail program that synchronizes copies the whole mailbox, without opening single messages."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.mailbox.access", "label": "Mailbox items accessed or sent", "use": ["user"], "lookFor": "Counts, folders, and signs of a full synchronization." },
            { "app": "totalhunt", "recipe": "cloud.storage.access", "label": "Bulk reads or downloads from storage", "use": ["user"], "lookFor": "Many files in a short time." }
          ],
          "vendor": [
            "Canada: under the federal private-sector law (PIPEDA), a breach that creates a real risk of significant harm must be reported to the Privacy Commissioner, and the affected people told, as soon as feasible. A record is kept of every breach. Quebec has its own law, with prompt notice to the Commission d'accès à l'information and a register. Other rules can apply to public bodies, health data, and some provinces. Legal or privacy decides."
          ],
          "coverage": "Mail, file, and app logs cover the account for the whole time the attacker had access",
          "answers": [
            { "id": "sensitive", "label": "Sensitive data was opened or copied", "go": "after", "finding": "The attacker opened or copied sensitive data. Legal or privacy must be told.", "urgent": ["sensitive"] },
            { "id": "other", "label": "Data was opened, and none of it is sensitive", "go": "after", "finding": "The attacker opened data, and none of it is sensitive." },
            { "id": "none", "label": "No data access found", "go": "after", "finding": "No access to data by the attacker was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "after", "gap": "Which data was opened is unknown. Tell legal or privacy what the account could reach." }
          ]
        },
        "after": {
          "level": 3,
          "title": "Quiet after containment?",
          "ask": "Is there new activity after containment?",
          "why": "Quiet logs after containment are the only sign that every way in is closed.",
          "how": [
            "Finish the containment steps under Urgent first, and write down when each was done.",
            "Then search again: sign-ins, background sign-ins, mail rules, and app activity, from that time on.",
            "Search again after a day."
          ],
          "traps": [
            "Access that was already granted can work for about an hour after the sessions are revoked.",
            "Apps with their own sessions may stay signed in. End those sessions in each app."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.signin.overview", "label": "A user's sign-ins", "use": ["user"], "lookFor": "Anything from an unknown address after the containment time." }
          ],
          "vendor": [
            "Microsoft Entra ID: access tokens last one hour by default. Apps that support continuous access evaluation end access sooner."
          ],
          "coverage": "All containment steps are done, and the logs cover at least several hours since then",
          "answers": [
            { "id": "new", "label": "Yes, there is new activity", "go": "fraud", "finding": "New suspicious activity appeared after containment, so a way in is still open.", "urgent": ["active"] },
            { "id": "quiet", "label": "No new activity found", "go": "fraud", "finding": "No new suspicious activity was found after containment.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "fraud", "gap": "Containment is not finished, or there was no check after it. The attacker may still have access." }
          ]
        },
        "fraud": {
          "level": 3,
          "title": "Payment fraud",
          "ask": "Did the attacker use the account for payment fraud?",
          "why": "A stolen mailbox is often only the tool. The goal is an invoice with another account number, and the money may already be on its way.",
          "how": [
            "Look again at the mail that was read or sent: invoices, bank details, salaries, or a conversation with a supplier.",
            "Ask the finance team about payments and changed bank details since the first bad sign-in.",
            "Ask the partners in these conversations whether they got strange requests."
          ],
          "traps": [
            "The attacker may only have read the mail here, and now writes to the partner from another address."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["user", "email"], "lookFor": "Messages about payments since the first bad sign-in, also from look-alike domains." }
          ],
          "coverage": "The mail that was read or sent was checked, and the finance team was asked",
          "answers": [
            { "id": "yes", "label": "Yes, or there are signs of it", "go": "playbook:email.bec", "else": "outcome:malicious", "finding": "The account shows signs of payment fraud, which needs its own investigation.", "urgent": ["active"] },
            { "id": "handled", "label": "Yes, and it was already investigated in this case", "go": "outcome:malicious", "finding": "The account was used for payment fraud, which was investigated in this case." },
            { "id": "none", "label": "No signs found", "go": "outcome:malicious", "finding": "No sign of payment fraud was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:malicious", "gap": "Whether the account was used for payment fraud could not be checked. Ask the finance team to confirm changes of bank details by phone." }
          ]
        }
      },
      "containment": {
        "preserve": [
          { "id": "save-signins", "text": "Export the sign-in logs of the user and the suspicious addresses, interactive and non-interactive, before they expire." },
          { "id": "save-changes", "text": "Export the audit log and the details of every MFA method, device, app consent, inbox rule, and forwarding address that was added." },
          { "id": "save-message", "text": "Save a copy of the phishing message, if there is one, with its full headers." }
        ],
        "contain": [
          { "id": "safe-channel", "text": "Tell the user and the incident lead by phone or in person.", "note": "The attacker may read the mail and chat of this account." },
          { "id": "disable", "text": "Disable the account until the next steps are done.", "note": "For a service account or a shared account, agree on it with the owner first." },
          { "id": "revoke", "text": "Revoke all sessions.", "note": "This alone is not enough: with the password, the attacker signs in again." },
          { "id": "reset", "text": "Reset the password, and give the new one to the user in person or by phone.", "note": "If the account is synchronized from Active Directory, reset it twice there." },
          { "id": "take-out", "text": "Take out what the attacker added: MFA methods, devices, app passwords, app consents, roles, inbox rules, and forwarding.", "destroys": "Each of these is evidence. Export the details first." },
          { "id": "app-sessions", "text": "End the sessions in important apps that keep their own sign-in, such as VPN, HR, and finance." },
          { "id": "block-address", "text": "Block the attacker's addresses and domains.", "note": "Check first that no customer or colleague shares them. Attackers change addresses, so this only helps a little." }
        ]
      },
      "outcomes": {
        "malicious": {
          "needs": ["trigger", "ongoing", "stakes", "success", "mfa", "baseline", "user", "persistence", "activity", "others", "entry", "tokens", "data", "after", "fraud"],
          "branches": [
            { "step": "attempt", "needs": ["trigger", "stakes", "success", "failure", "spray", "later", "attempt"] }
          ],
          "actions": [
            { "id": "new-password", "text": "If the password was right or may have been, reset it. Ask the user to change it wherever else it is used." },
            { "id": "stronger-mfa", "text": "Move the user to a passkey or security key, and close the sign-in ways that do not ask for MFA." },
            { "id": "warn-contacts", "text": "Warn colleagues and partners who got messages from the account." },
            { "id": "legal", "text": "Tell legal or privacy which data was reached, with times." },
            { "id": "watch-account", "text": "Watch the account and the attacker's addresses for at least two weeks." }
          ]
        },
        "benign": {
          "needs": ["trigger", "success", "mfa", "baseline", "history", "user"],
          "branches": [
            { "step": "attempt", "needs": ["trigger", "success", "failure", "spray", "later", "attempt"] }
          ],
          "actions": [
            { "id": "fix-cause", "text": "Fix the cause if there is one: an old password on a device, or a VPN that the rule does not know." },
            { "id": "travel-note", "text": "If travel explains it, note the end date, so that the next alert is not closed for the same reason." }
          ]
        },
        "false-positive": {
          "needs": ["trigger", "success", "baseline"],
          "branches": [
            { "step": "attempt", "needs": ["trigger", "success", "failure", "spray"] }
          ],
          "actions": [
            { "id": "tune-rule", "text": "Send the owner of the rule this event, and the exact address range, device, or field that was read incorrectly." },
            { "id": "test-rule", "text": "Ask for a test that the changed rule still catches a real sign-in from a new place." }
          ]
        },
        "inconclusive": {
          "needs": ["trigger", "ongoing", "stakes", "success", "mfa", "baseline", "history", "user", "persistence", "activity", "others"],
          "branches": [
            { "step": "attempt", "needs": ["trigger", "ongoing", "stakes", "success", "failure", "spray", "later", "attempt"] }
          ],
          "actions": [
            { "id": "safe-reset", "text": "Revoke the sessions and reset the password anyway.", "note": "It costs little, and it ends the access if there was any." },
            { "id": "get-logs", "text": "Request the missing logs from whoever has them, before they expire." },
            { "id": "watch-user", "text": "Set up monitoring for the user and the addresses, with a date for the next look." }
          ]
        }
      }
    }
  ]
});
