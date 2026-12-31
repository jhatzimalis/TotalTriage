// The example on the start page: the same JSON as a saved case file, and it goes through the same checks. All data is
// invented, with names and addresses that are reserved for documentation.
totaltriageData('example-case', {
  "app": "totaltriage",
  "schemaVersion": 1,
  "case": {
    "started": "2026-12-29T09:30:00.000Z",
    "playbook": "identity.suspicious-signin",
    "trail": [
      "identity.suspicious-signin"
    ],
    "step": "trigger",
    "answers": [
      {
        "playbook": "generic.alert",
        "step": "trigger",
        "answer": "known",
        "basis": "seen",
        "evidence": "Rule 118 matched: two successful sign-ins of one user, 22 minutes apart, from addresses that are listed in two countries. Raw events read in the SIEM.",
        "covered": false,
        "at": "2026-12-29T09:36:00.000Z"
      },
      {
        "playbook": "generic.alert",
        "step": "ongoing",
        "answer": "active",
        "basis": "seen",
        "evidence": "The session was still reading mail from 203.0.113.77 at 09:33 UTC.",
        "covered": false,
        "at": "2026-12-29T09:42:00.000Z"
      },
      {
        "playbook": "generic.alert",
        "step": "stakes",
        "answer": "sensitive",
        "basis": "seen",
        "evidence": "M. Rivera is a buyer with no admin roles, also none that can be activated. The mailbox holds supplier bank details, and the session was opening mail.",
        "covered": false,
        "at": "2026-12-29T09:48:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "step": "success",
        "answer": "yes",
        "basis": "seen",
        "evidence": "Both sign-ins have the result \"success\" in the raw events.",
        "covered": false,
        "at": "2026-12-29T09:54:00.000Z"
      },
      {
        "playbook": "generic.alert",
        "step": "statement",
        "answer": "written",
        "basis": "seen",
        "evidence": "",
        "covered": false,
        "at": "2026-12-29T10:00:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "step": "mfa",
        "answer": "token",
        "basis": "seen",
        "evidence": "The prompt was answered at 08:43 from 198.51.100.23. The sign-in at 09:05 from 203.0.113.77 used that session, with no new prompt.",
        "covered": false,
        "at": "2026-12-29T10:06:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "step": "baseline",
        "answer": "unusual",
        "basis": "seen",
        "evidence": "35 days of sign-ins: always 192.0.2.10 (office) and the managed laptop LT-0231. Both new addresses belong to a hosting company, and the device is not managed.",
        "covered": true,
        "at": "2026-12-29T10:12:00.000Z"
      },
      {
        "playbook": "generic.alert",
        "step": "history",
        "answer": "none",
        "basis": "seen",
        "evidence": "SIEM, SOAR, and tickets for 90 days. No travel, new phone, or VPN change is on record.",
        "covered": true,
        "at": "2026-12-29T10:18:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "step": "user",
        "answer": "denied",
        "basis": "told",
        "evidence": "M. Rivera, called at the desk number from the directory at 10:12 UTC: was in the office all morning, opened a \"shared invoice\" link at about 08:40, and signed in there.",
        "covered": false,
        "at": "2026-12-29T10:24:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "step": "persistence",
        "answer": "attacker",
        "basis": "seen",
        "evidence": "Audit log: an authenticator app was added at 09:08, and an inbox rule named \"..\" at 09:12 that moves mail with \"invoice\" to RSS Feeds. The user knows neither.",
        "covered": false,
        "at": "2026-12-29T10:30:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "step": "activity",
        "answer": "data",
        "basis": "seen",
        "evidence": "Mailbox log: 14 messages of two supplier threads were opened from 203.0.113.77 between 09:06 and 09:33. The message trace shows nothing sent.",
        "covered": false,
        "at": "2026-12-29T10:36:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "step": "others",
        "answer": "none",
        "basis": "seen",
        "evidence": "All sign-ins since 28 December for both addresses and the same client. One colleague received the message and did not click.",
        "covered": true,
        "at": "2026-12-29T10:42:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "step": "verdict",
        "answer": "malicious",
        "basis": "seen",
        "evidence": "A session in a new place, an MFA method the user does not know, and a rule that hides mail. None of the expected harmless signs was there.",
        "covered": false,
        "at": "2026-12-29T10:48:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "step": "entry",
        "answer": "page",
        "basis": "seen",
        "evidence": "Click log: login.example.net was opened at 08:41 from LT-0231. The first bad sign-in followed two minutes later.",
        "covered": false,
        "at": "2026-12-29T10:54:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "step": "tokens",
        "answer": "unknown",
        "basis": "seen",
        "evidence": "The non-interactive log shows nothing after 10:20. The log for app sign-ins is not collected in the SIEM.",
        "covered": false,
        "at": "2026-12-29T11:00:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "step": "data",
        "answer": "sensitive",
        "basis": "seen",
        "evidence": "14 messages with supplier bank details. No file downloads in the file log.",
        "covered": false,
        "at": "2026-12-29T11:06:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "step": "after",
        "answer": "quiet",
        "basis": "seen",
        "evidence": "Searched again at 16:30 UTC: no sign-in, background sign-in, or rule from an unknown address since 10:20.",
        "covered": true,
        "at": "2026-12-29T11:12:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "step": "fraud",
        "answer": "none",
        "basis": "seen",
        "evidence": "The finance team found no payment and no changed bank details since 08:43 UTC. Both suppliers were called and got no strange request.",
        "covered": true,
        "at": "2026-12-29T11:20:00.000Z"
      }
    ],
    "fields": {
      "alertTitle": "Example: impossible travel for one user",
      "alertSource": "Example Identity, rule 118 \"Impossible travel\"",
      "alertTime": "2026-12-29T09:05",
      "behavior": "Someone uses an account from two places that are too far apart for the time between the sign-ins. This can mean that the password or the session was stolen.",
      "logic": "Two successful sign-ins of one user within 60 minutes, from addresses listed in different countries. Known VPN addresses are excluded.",
      "rawEvent": "2026-12-29T08:43:10Z user=m.rivera@example.com ip=198.51.100.23 app=\"Webmail\" result=success mfa=prompt device=unmanaged\n2026-12-29T09:05:41Z user=m.rivera@example.com ip=203.0.113.77 app=\"Webmail\" result=success mfa=existing-session device=unmanaged",
      "statement": "the session of m.rivera@example.com, opened from 198.51.100.23 at 08:43 UTC, was used from 203.0.113.77 at 09:05 UTC",
      "ifMalicious": "A message with a link shortly before 08:43, a hosting address, and changes to MFA or the inbox after 09:05.",
      "ifBenign": "A known VPN or phone network, the managed laptop in both sign-ins, and a user who can describe both.",
      "reasoning": "The user did not sign in from either address, and entered the password on a page that was opened from a message. After that, the same session added an MFA method and a rule that hides invoices.",
      "opposite": "If this were a VPN or a phone, both sign-ins would come from the managed laptop, others would share the addresses, and the user would know the new authenticator app.",
      "impact": "One mailbox was open to the attacker from 08:43 to 10:20 UTC. 14 messages with supplier bank details were read. Nothing was sent.",
      "scope": "The account m.rivera@example.com. No other account and no computer was affected as far as the logs show. App sign-ins were not checked.",
      "recommendations": "Call both suppliers on a known number, and confirm any change of bank details by phone.\nMove buyers and finance to passkeys or security keys.\nCollect the log of app sign-ins in the SIEM.",
      "escalationNeed": "Tell both suppliers today that their bank details were read, and decide whether the privacy office must report it.",
      "escalationFrom": "Head of finance and the privacy office, by 2026-12-29 17:00 UTC",
      "notes": "This is an example. All names, addresses, and events are invented. Change an answer, or open a step from the path, to see what happens to the record."
    },
    "entities": [
      {
        "type": "user",
        "sub": "",
        "value": "m.rivera@example.com",
        "verdict": "Untriaged",
        "role": "target",
        "note": "Buyer, no admin roles"
      },
      {
        "type": "host",
        "sub": "",
        "value": "LT-0231",
        "verdict": "Clean",
        "role": "related",
        "note": "Managed laptop. The click came from here, and a scan found nothing"
      },
      {
        "type": "ip",
        "sub": "IPv4",
        "value": "198.51.100.23",
        "verdict": "Malicious",
        "role": "actor",
        "note": "Fake sign-in page passed the sign-in on from here"
      },
      {
        "type": "ip",
        "sub": "IPv4",
        "value": "203.0.113.77",
        "verdict": "Malicious",
        "role": "actor",
        "note": "Used the stolen session"
      },
      {
        "type": "domain",
        "sub": "Domain",
        "value": "login.example.net",
        "verdict": "Malicious",
        "role": "actor",
        "note": "Fake sign-in page"
      },
      {
        "type": "ip",
        "sub": "IPv4",
        "value": "192.0.2.10",
        "verdict": "Clean",
        "role": "related",
        "note": "Office address"
      }
    ],
    "timeline": [
      {
        "at": "2026-12-29T08:12",
        "text": "Message \"Shared invoice\" arrived with a link to login.example.net",
        "recorded": "2026-12-29T11:00:00.000Z"
      },
      {
        "at": "2026-12-29T08:41",
        "text": "The user opened the link on LT-0231",
        "recorded": "2026-12-29T11:01:00.000Z"
      },
      {
        "at": "2026-12-29T08:43",
        "text": "First bad sign-in from 198.51.100.23. The user answered the MFA prompt on the fake page",
        "recorded": "2026-12-29T11:02:00.000Z"
      },
      {
        "at": "2026-12-29T09:08",
        "text": "An authenticator app was added from 203.0.113.77",
        "recorded": "2026-12-29T11:03:00.000Z"
      },
      {
        "at": "2026-12-29T09:12",
        "text": "Inbox rule \"..\" was created. It moves mail with \"invoice\" to RSS Feeds",
        "recorded": "2026-12-29T11:04:00.000Z"
      },
      {
        "at": "2026-12-29T09:33",
        "text": "Last mail opened by the attacker",
        "recorded": "2026-12-29T11:05:00.000Z"
      },
      {
        "at": "2026-12-29T10:20",
        "text": "Account disabled and sessions revoked",
        "recorded": "2026-12-29T11:06:00.000Z"
      }
    ],
    "actions": [
      {
        "playbook": "identity.suspicious-signin",
        "id": "save-signins",
        "status": "done",
        "at": "2026-12-29T10:02:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "save-changes",
        "status": "done",
        "at": "2026-12-29T10:08:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "safe-channel",
        "status": "done",
        "at": "2026-12-29T10:12:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "disable",
        "status": "done",
        "at": "2026-12-29T10:19:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "revoke",
        "status": "done",
        "at": "2026-12-29T10:20:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "reset",
        "status": "done",
        "at": "2026-12-29T10:35:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "take-out",
        "status": "done",
        "at": "2026-12-29T10:48:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "save-message",
        "status": "done",
        "at": "2026-12-29T10:55:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "app-sessions",
        "status": "done",
        "at": "2026-12-29T11:05:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "block-address",
        "status": "done",
        "at": "2026-12-29T11:10:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "legal",
        "status": "done",
        "at": "2026-12-29T11:30:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "watch-account",
        "status": "todo",
        "at": "2026-12-29T11:32:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "stronger-mfa",
        "status": "todo",
        "at": "2026-12-29T11:33:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "warn-contacts",
        "status": "na",
        "at": "2026-12-29T11:34:00.000Z"
      },
      {
        "playbook": "identity.suspicious-signin",
        "id": "new-password",
        "status": "na",
        "at": "2026-12-29T11:34:00.000Z"
      }
    ],
    "ownActions": [
      {
        "text": "Ask the identity team for the log of app sign-ins since 08:43 UTC",
        "status": "todo",
        "at": "2026-12-29T11:40:00.000Z"
      }
    ],
    "signs": {},
    "outcome": "malicious",
    "confidence": "high",
    "tested": "yes",
    "template": "",
    "escalate": false,
    "aiStatements": [],
    "recordSections": []
  }
});
