// The playbook for any alert. Strict JSON between the parentheses. The format is checked by cleanPlaybook in
// js/validation.js. "go" names a step, "outcome:<id>", or "playbook:<id>" ("else" is used while that playbook is
// not in this copy).
totaltriageData('playbook-generic-alert', {
  "schemaVersion": 1,
  "playbooks": [
    {
      "id": "generic.alert",
      "title": "Any alert",
      "about": "Use it when no specific playbook fits, or when you do not know yet what you are looking at.",
      "version": 4,
      "reviewed": "2026-12-31",
      "match": { "words": ["alert"], "entities": [] },
      "sources": [
        "https://www.cisa.gov/stopransomware/ive-been-hit-ransomware",
        "https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account",
        "https://csrc.nist.gov/pubs/sp/800/61/r3/final",
        "https://www.cyber.gc.ca/en/incident-management",
        "https://antifraudcentre-centreantifraude.ca/report-signalez-eng.htm",
        "https://www.priv.gc.ca/en/privacy-topics/privacy-for-businesses/privacy-breaches-at-your-business/gd_pb_201810/",
        "https://www.legisquebec.gouv.qc.ca/en/document/cs/p-39.1"
      ],
      "start": "trigger",
      "steps": {
        "trigger": {
          "level": 1,
          "title": "What made it fire",
          "ask": "What exactly made this rule fire?",
          "why": "The title is a label, not a finding. If you know what the rule matched, you know what to check. If you do not, you investigate the title.",
          "how": [
            "Title: what does it claim?",
            "Description: what behavior is the rule meant to catch, and why is that bad?",
            "Logic: open the rule. Which fields, threshold, time window, and exclusions made it match?",
            "Output: read the raw event, not only the summary.",
            "Entities: list every user, host, address, and file. Which one is the actor, and which one is the target?"
          ],
          "traps": [
            "Vendor descriptions are generic. Check that the text fits this event.",
            "The address in the alert can be a NAT, VPN, or proxy that many people share. That is not the attacker yet."
          ],
          "fields": ["alertTitle", "alertSource", "alertTime", "behavior", "logic", "rawEvent", "entities"],
          "answers": [
            { "id": "known", "label": "I can say which event and which condition matched", "go": "ongoing", "finding": "The event and the rule condition that matched are identified." },
            { "id": "partly", "label": "I have the event, but the rule logic is hidden", "go": "ongoing", "finding": "The event is identified. The rule logic is not visible, so why it matched is inferred.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "ongoing", "gap": "What made the rule fire is unknown. Ask whoever owns the rule for its logic and the raw event." }
          ]
        },
        "ongoing": {
          "level": 1,
          "title": "Still happening?",
          "ask": "Is it still happening, or has it been stopped?",
          "why": "Activity in progress changes the order of work: contain first, explain later.",
          "how": [
            "Compare the event time with the time now. Alerts can arrive hours late.",
            "Look for newer events from the same user, host, or address.",
            "Check whether a security tool acted, and what exactly it did: blocked, quarantined, or only reported."
          ],
          "traps": [
            "\"Remediated\" often covers one file or one message, not what ran before it.",
            "A blocked attempt shows that someone tried. The next attempt may use another way in."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "search.any.keyword", "label": "Where a value appears, across every table", "use": ["user", "host", "ip"], "lookFor": "Events for the same user, host, or address that are newer than the alert." }
          ],
          "answers": [
            { "id": "active", "label": "Yes, it is happening now", "go": "stakes", "finding": "The activity was still in progress at the time of the check.", "urgent": ["active"] },
            { "id": "blocked", "label": "It was blocked before it took effect", "go": "stakes", "finding": "A control blocked the activity before it took effect." },
            { "id": "stopped", "label": "It happened and has stopped, or was remediated", "go": "stakes", "finding": "The activity took place and has stopped or was remediated." },
            { "id": "unknown", "label": "Can't tell", "go": "stakes", "gap": "Whether the activity is still in progress is unknown. Treat it as in progress until a source shows otherwise." }
          ]
        },
        "stakes": {
          "level": 1,
          "title": "What is at stake",
          "ask": "Does it involve something that cannot wait?",
          "why": "Privileged accounts, critical systems, ransomware signs, and sensitive data need an escalation now, before the investigation is finished.",
          "how": [
            "Look up the user's roles and groups, not only the job title. Include service accounts.",
            "Look up what the host does. A domain controller, identity server, backup server, or hypervisor counts as critical.",
            "Ransomware signs: many files renamed or encrypted, a ransom note, backups or shadow copies deleted, security tools stopped.",
            "If more than one applies, pick the most serious one and tick the others under Urgent."
          ],
          "traps": [
            "A normal user on an administrator's workstation can reach the administrator's sessions.",
            "Isolating a workstation is routine. Isolating a server or a domain controller can stop the business."
          ],
          "answers": [
            { "id": "ransomware", "label": "Ransomware signs", "go": "playbook:endpoint.ransomware", "else": "real", "finding": "Signs of ransomware are present.", "urgent": ["ransomware"] },
            { "id": "privileged", "label": "A privileged account or a critical system", "go": "real", "finding": "A privileged account or a critical system is involved.", "urgent": ["privileged"] },
            { "id": "sensitive", "label": "Sensitive data was accessed", "go": "real", "finding": "Sensitive data was accessed.", "urgent": ["sensitive"] },
            { "id": "none", "label": "I checked, and none of these", "go": "real", "finding": "No privileged account, critical system, ransomware sign, or sensitive data is involved." },
            { "id": "unknown", "label": "Can't tell", "go": "real", "gap": "The importance of the user, host, or data is unknown. Ask the asset or identity owner." }
          ]
        },
        "real": {
          "level": 1,
          "title": "Real and complete event",
          "ask": "Is the raw event real and complete?",
          "why": "Parsing errors, test data, and delayed logs create alerts about things that did not happen, or did not happen then.",
          "how": [
            "Open the raw event and compare it with the parsed fields: user, address, action, and result.",
            "Compare the time of the event with the time it was received, both in UTC.",
            "Check for a test marker, a lab host, or a simulation run by your own team."
          ],
          "traps": [
            "A time zone mistake makes normal work look like activity at 3 a.m.",
            "An announced test can hide a real attack. Match the exact host, account, and time."
          ],
          "answers": [
            { "id": "real", "label": "Yes, the event is real and matches the alert", "go": "statement", "finding": "The raw event exists, is complete, and matches the alert." },
            { "id": "wrong", "label": "No, it is a parsing error, a duplicate, or test data", "go": "outcome:false-positive", "finding": "The raw event does not support the alert: it is a parsing error, a duplicate, or test data." },
            { "id": "unknown", "label": "Can't tell", "go": "statement", "gap": "The raw event was not available, so the alert could not be checked against it." }
          ]
        },
        "statement": {
          "level": 1,
          "title": "Testable statement",
          "record": false,
          "ask": "Can you state what happened in a way that can be tested?",
          "why": "One sentence decides which logs you need. Writing down both explanations now stops you from collecting only what fits the first one.",
          "how": [
            "Write: the rule fired because X did Y to Z at T.",
            "Write what else must be there if this is malicious.",
            "Write what must be there if this is harmless."
          ],
          "traps": [
            "\"Suspicious activity by user\" is not testable. Name the action, the object, and the time."
          ],
          "fields": ["statement", "ifMalicious", "ifBenign"],
          "answers": [
            { "id": "written", "label": "Yes, it is written down", "go": "history", "finding": "A testable statement was written, with the evidence expected for each explanation." },
            { "id": "unknown", "label": "Can't tell", "go": "history", "gap": "The evidence did not allow a testable statement yet. Come back to it after the next checks." }
          ]
        },
        "history": {
          "level": 1,
          "title": "Seen before?",
          "ask": "Has this fired before for the same user, host, or indicator?",
          "why": "Past cases show whether this is a known pattern. They also show who has already looked at it.",
          "how": [
            "Search the SIEM and SOAR for earlier alerts and escalations on the same user, host, address, hash, and keywords.",
            "Search tickets, change records, and team mail for the same names.",
            "Read how the earlier case was closed, and on what evidence."
          ],
          "traps": [
            "An earlier \"benign\" may have been a guess. Check that its reason also holds today.",
            "The same alert every day can hide the one day that is different."
          ],
          "coverage": "The search covered the SIEM or SOAR and the ticket system, for at least the last 30 days",
          "answers": [
            { "id": "same", "label": "Yes, and the old conclusion was well founded and fits this case", "go": "reason", "finding": "The same alert was seen before for this entity. The earlier conclusion was based on evidence and fits this case." },
            { "id": "doubtful", "label": "Yes, but the old conclusion is weak or does not fit", "go": "reason", "finding": "The same alert was seen before, but the earlier conclusion is not well supported or does not fit this case." },
            { "id": "none", "label": "Nothing found", "go": "reason", "finding": "No earlier alert or case was found for these entities.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "reason", "gap": "Past alerts and tickets could not be searched." }
          ]
        },
        "reason": {
          "level": 1,
          "title": "Verified business reason",
          "ask": "Is there a verified business reason for exactly this activity?",
          "why": "Scanners, administrators, and automation cause many alerts. \"Probably IT\" is a guess until someone who would know confirms it.",
          "how": [
            "Look for a change ticket or a scheduled job that names the same host, account, and time.",
            "Ask the owner about the exact action and time. Use a channel that the possibly affected account cannot control, such as the phone.",
            "Record who confirmed it and when, on the Conclude page."
          ],
          "traps": [
            "Admin scripts, remote support tools, and AI assistants or agents can look like an attack. Attackers use the same tools, so the tool itself settles nothing.",
            "A ticket that covers the host but not the account or the time does not cover this activity.",
            "\"Yes, that was me\" to a vague question is not a confirmation."
          ],
          "answers": [
            { "id": "verified", "label": "Yes, confirmed, and it covers exactly this activity", "go": "outcome:benign", "finding": "The activity is authorized, and the confirmation covers this account, system, action, and time." },
            { "id": "claimed", "label": "Someone says so, but it is not confirmed or does not fully match", "go": "type", "finding": "A business reason was suggested, but it is not confirmed or does not cover all of the activity.", "assumption": true },
            { "id": "none", "label": "No reason found", "go": "type", "finding": "No business reason was found for this activity." },
            { "id": "unknown", "label": "Can't tell", "go": "type", "gap": "Nobody who could confirm or deny a business reason has answered yet." }
          ]
        },
        "type": {
          "level": 1,
          "title": "Kind of activity",
          "record": false,
          "ask": "What kind of activity is this?",
          "why": "A specific playbook asks better questions. Your answers so far stay in the case.",
          "how": [
            "Choose by what the raw event shows, not by the alert title.",
            "If this copy has a playbook for it, the next button opens it. If not, this playbook continues."
          ],
          "answers": [
            { "id": "signin", "label": "A sign-in or an account", "go": "playbook:identity.suspicious-signin", "else": "lookup", "finding": "The activity is about a sign-in or an account." },
            { "id": "email", "label": "An email message", "go": "playbook:email.phishing", "else": "lookup", "finding": "The activity is about an email message." },
            { "id": "malware", "label": "A malicious or unknown file", "go": "playbook:endpoint.malware", "else": "lookup", "finding": "The activity is about a file on an endpoint." },
            { "id": "process", "label": "A process or a command line", "go": "playbook:endpoint.suspicious-process", "else": "lookup", "finding": "The activity is about a process or a command line." },
            { "id": "ransomware", "label": "Encrypted files, a ransom note, or deleted backups", "go": "playbook:endpoint.ransomware", "else": "lookup", "finding": "The activity is about encrypted files, a ransom note, or deleted backups.", "urgent": ["ransomware"] },
            { "id": "payment", "label": "A payment, an invoice, or changed bank details", "go": "playbook:email.bec", "else": "lookup", "finding": "The activity is about a payment, an invoice, or changed bank details." },
            { "id": "data", "label": "Data leaving the organization", "go": "playbook:data.exfiltration", "else": "lookup", "finding": "The activity is about data leaving the organization." },
            { "id": "web", "label": "An attack on a web server or application", "go": "playbook:web.exploitation", "else": "lookup", "finding": "The activity is about a web server or application." },
            { "id": "cloud", "label": "Cloud keys, roles, or resources", "go": "playbook:cloud.credential-abuse", "else": "lookup", "finding": "The activity is about cloud credentials or resources." },
            { "id": "other", "label": "None of these", "go": "lookup", "finding": "No specific type of activity fits." },
            { "id": "unknown", "label": "Can't tell", "go": "lookup", "gap": "The kind of activity is not clear yet." }
          ]
        },
        "lookup": {
          "level": 2,
          "title": "External indicators",
          "ask": "What do reputation sources say about the external indicators?",
          "why": "Known bad infrastructure makes your case quickly. A clean result proves nothing.",
          "how": [
            "Look up every external address, domain, URL, and file hash in the event, not only the one in the title.",
            "Check the age of the domain, the owner of the address, and when the file was first seen.",
            "Set a verdict for each one under Entities."
          ],
          "traps": [
            "A clean reputation is not the same as benign. New infrastructure has no history.",
            "Shared hosting and content networks serve good and bad sites from one address.",
            "Look up the hash of a file. Do not upload an internal file to a public service."
          ],
          "tools": [
            { "app": "totalosint", "label": "Look up indicators", "use": ["ip", "domain", "hash"], "lookFor": "Several independent sources that agree, and dates that fit the time of the alert." }
          ],
          "coverage": "Every external indicator in the raw event was looked up in more than one source",
          "answers": [
            { "id": "bad", "label": "At least one is known to be malicious", "go": "baseline", "finding": "At least one external indicator is known to be malicious." },
            { "id": "clean", "label": "Nothing bad is known", "go": "baseline", "finding": "Reputation sources report nothing bad about the external indicators. This does not show that they are harmless.", "absence": true },
            { "id": "internal", "label": "There are no external indicators", "go": "baseline", "finding": "The event holds no external indicators." },
            { "id": "unknown", "label": "Can't tell", "go": "baseline", "gap": "The external indicators were not looked up." }
          ]
        },
        "baseline": {
          "level": 2,
          "title": "Normal for this entity?",
          "ask": "Is this normal for this user or host, and for others like it?",
          "why": "Unusual is not malicious, and usual is not harmless. Together with the other checks it shows which explanation fits.",
          "how": [
            "Compare with the last 30 days for the same user or host: times, addresses, programs, and amounts.",
            "Compare with peers: the same team, the same server role.",
            "Check what changed: a new job, a new device, travel, or a new tool."
          ],
          "traps": [
            "If the attacker was there before the 30 days started, the bad activity is part of the baseline.",
            "VPN exits and mobile carriers can make one person appear in two countries."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.signin.baseline", "label": "A user's usual sign-ins, against the alert window", "use": ["user"], "lookFor": "Addresses, countries, apps, or devices that appear only in the alert window." },
            { "app": "totalhunt", "recipe": "endpoint.process.commandline", "label": "Command lines that match a pattern", "use": ["host", "process"], "lookFor": "The same command on this host or its peers before the alert." }
          ],
          "coverage": "The logs hold about 30 days for this user or host",
          "answers": [
            { "id": "normal", "label": "Yes, it is a regular pattern here", "go": "around", "finding": "The activity matches a regular pattern for this entity." },
            { "id": "peers", "label": "New for this one, but normal for its peers", "go": "around", "finding": "The activity is new for this entity but common among its peers." },
            { "id": "unusual", "label": "No, nothing like it was found before", "go": "around", "finding": "Nothing like this activity was found earlier for this entity or its peers.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "around", "gap": "There was no history to compare with." }
          ]
        },
        "around": {
          "level": 2,
          "title": "Before and after",
          "ask": "What happened before and after, on the same user or host?",
          "why": "An alert shows one moment. What led to it and what followed separates an attack from an odd but harmless event.",
          "how": [
            "Read at least one hour before and several hours after. Go further if you find something.",
            "Before: a message, a download, a sign-in, or a new device.",
            "After: new processes, connections, accounts, rules, scheduled tasks, or large transfers.",
            "Add the important events to the timeline, in UTC."
          ],
          "traps": [
            "No results does not mean nothing happened. Confirm that the log source covers this entity at this time.",
            "A gap in logs that are normally there is a finding too."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.timeline.host", "label": "Everything on one host around a time", "use": ["host"], "lookFor": "What started the activity, and anything new right after it." },
            { "app": "totalhunt", "recipe": "identity.account.changes", "label": "MFA, password, and role changes", "use": ["user"], "lookFor": "Changes shortly after the alert time." }
          ],
          "coverage": "The log source covers this user or host for the whole time range",
          "answers": [
            { "id": "bad", "label": "Related activity that fits an attack", "go": "others", "finding": "Activity before or after the alert fits an attack." },
            { "id": "harmless", "label": "Related activity that fits a harmless explanation", "go": "others", "finding": "Activity before and after the alert fits a harmless explanation." },
            { "id": "nothing", "label": "Nothing related found", "go": "others", "finding": "No related activity was found before or after the alert.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "others", "gap": "Activity before and after the alert could not be checked." }
          ]
        },
        "others": {
          "level": 2,
          "title": "Who else?",
          "ask": "Do other users or hosts show the same thing?",
          "why": "One alert can be the only visible part of something larger. A wide and even spread can also point to a software rollout.",
          "how": [
            "Search all users and hosts for the same address, domain, hash, subject, or command line.",
            "Search for the same technique without the same indicator. Indicators change between targets.",
            "Add every affected user and host under Entities."
          ],
          "traps": [
            "Only alerts were searched, not logs. Others may be affected without an alert."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.network.by-indicator", "label": "Devices that contacted an address or domain", "use": ["ip", "domain"], "lookFor": "Hosts that are not in the alert." },
            { "app": "totalhunt", "recipe": "endpoint.file.by-hash", "label": "Where a file hash has been seen", "use": ["hash"], "lookFor": "The first host and time the file appeared." },
            { "app": "totalhunt", "recipe": "identity.signin.by-ip", "label": "Every account seen from an address", "use": ["ip"], "lookFor": "Accounts that have no reason to share this address." }
          ],
          "coverage": "The search covered logs from all users and hosts, not only alerts",
          "answers": [
            { "id": "more", "label": "Yes, others show signs of an attack", "go": "verdict", "finding": "Other users or hosts show the same signs." },
            { "id": "common", "label": "Yes, widely, and it looks like normal software or a rollout", "go": "verdict", "finding": "The same activity appears widely and fits normal software or a rollout." },
            { "id": "none", "label": "No others found", "go": "verdict", "finding": "No other users or hosts with the same activity were found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "verdict", "gap": "Whether others are affected could not be checked." }
          ]
        },
        "verdict": {
          "level": 2,
          "title": "What the evidence supports",
          "record": false,
          "ask": "Read your statement again. What does the evidence support?",
          "why": "Decide on what you saw, not on what is likely in general. \"Inconclusive\" with a clear list of what is missing is a good result.",
          "how": [
            "Compare the evidence with both lists: what you expected if malicious, and if harmless.",
            "Look at the gaps. Could one of them change the answer?",
            "If you know an attack took place, continue with level 3 before you conclude."
          ],
          "traps": [
            "Not finding proof of an attack is not proof of a harmless cause."
          ],
          "answers": [
            { "id": "malicious", "label": "An attack: find out how far it went", "go": "reach", "finding": "The evidence supports malicious activity." },
            { "id": "contained", "label": "An attack, and it was blocked with no effect", "go": "outcome:malicious", "finding": "The evidence supports malicious activity that was blocked before it had an effect." },
            { "id": "benign", "label": "The rule was right, and the activity is authorized", "go": "outcome:benign", "finding": "The evidence supports authorized activity." },
            { "id": "false", "label": "The rule matched something it should not", "go": "outcome:false-positive", "finding": "The evidence shows that the rule matched something it was not meant to catch." },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:inconclusive", "gap": "The evidence does not separate the possible explanations." }
          ]
        },
        "reach": {
          "level": 3,
          "title": "How far it went",
          "ask": "Did it reach other accounts, systems, or data?",
          "why": "Containment that misses one system lets the attacker return. The size of the case also decides who must be told.",
          "how": [
            "List every account that was used on the affected hosts. Treat their credentials as exposed.",
            "Follow remote logons from each affected host and account, step by step, until nothing new appears.",
            "Check what data the affected accounts opened, copied, or sent."
          ],
          "traps": [
            "Stopping at the first clean host. Follow the accounts as well as the hosts.",
            "Whether data was only viewable or was really opened matters to legal and privacy teams. Record which one you know."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.logon.activity", "label": "Local, remote, and RDP logons on a host", "use": ["host", "user"], "lookFor": "Logons from an affected host to others." },
            { "app": "totalhunt", "recipe": "network.egress.volume", "label": "Unusual outbound volume", "use": ["host"], "lookFor": "Large transfers after the first bad event." }
          ],
          "vendor": [
            "Canada: under the federal private-sector law (PIPEDA), a breach that creates a real risk of significant harm must be reported to the Privacy Commissioner, and the affected people told, as soon as feasible. A record is kept of every breach. Quebec has its own law, with prompt notice to the Commission d'accès à l'information and a register. Other rules can apply to public bodies, health data, and some provinces. Legal or privacy decides.",
            "Canada: report it to the local police, to the Canadian Anti-Fraud Centre (reportcyberandfraud.canada.ca or 1-888-495-8501), and to the Canadian Centre for Cyber Security (My Cyber Portal or contact@cyber.gc.ca)."
          ],
          "coverage": "Logon and data access logs cover every affected account and host since the first bad event",
          "answers": [
            { "id": "spread", "label": "Yes, it reached other accounts or systems", "go": "entry", "finding": "The attacker reached other accounts or systems.", "urgent": ["active"] },
            { "id": "data", "label": "Yes, sensitive data was accessed", "go": "entry", "finding": "The attacker accessed sensitive data.", "urgent": ["sensitive"] },
            { "id": "limited", "label": "No, nothing beyond the first user or host was found", "go": "entry", "finding": "No activity was found beyond the first user or host.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "entry", "gap": "How far the attacker got is unknown." }
          ]
        },
        "entry": {
          "level": 3,
          "title": "How they got in",
          "ask": "Do you know how they got in?",
          "why": "If the way in stays open, the same case comes back.",
          "how": [
            "Work back from the first bad event, not from the alert.",
            "Check the common ways: a phishing message, a stolen or reused password, a stolen session, an exposed service, a malicious download, or a supplier's access.",
            "Check that the event you found comes before all other bad activity."
          ],
          "traps": [
            "The first event you can see may only be the oldest one your logs still hold."
          ],
          "answers": [
            { "id": "known", "label": "Yes, evidence shows it", "go": "foothold", "finding": "The way in is known and supported by evidence." },
            { "id": "likely", "label": "There is a likely way, but no evidence", "go": "foothold", "finding": "There is a likely way in, but no direct evidence.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "foothold", "gap": "How the attacker got in is unknown, so the way in may still be open." }
          ]
        },
        "foothold": {
          "level": 3,
          "title": "Are they still here?",
          "ask": "Did they leave a way to come back?",
          "why": "A password reset or a cleaned host does not help if the attacker added another way in.",
          "how": [
            "Accounts: new MFA methods, devices, app passwords, app consents, roles, inbox rules, and forwarding.",
            "Hosts: new services, scheduled tasks, run keys, local users, and remote access tools.",
            "Cloud: new keys, roles, and service accounts.",
            "After containment, check again for new activity."
          ],
          "traps": [
            "Finding one does not mean you found all of them.",
            "A legitimate remote support tool can be the attacker's way back. Check who installed it."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.persistence.changes", "label": "New services, scheduled tasks, and run keys", "use": ["host"], "lookFor": "Anything created after the first bad event." },
            { "app": "totalhunt", "recipe": "identity.app.consent", "label": "App consents and new app credentials", "use": ["user"], "lookFor": "Apps that nobody recognizes." },
            { "app": "totalhunt", "recipe": "email.mailbox.rules", "label": "Inbox rules and forwarding", "use": ["user"], "lookFor": "Rules that delete, move, or forward mail." }
          ],
          "coverage": "Accounts, hosts, and cloud resources in the case were each checked",
          "answers": [
            { "id": "found", "label": "Yes, at least one was found", "go": "outcome:malicious", "finding": "The attacker left at least one way to come back.", "urgent": ["active"] },
            { "id": "none", "label": "None found", "go": "outcome:malicious", "finding": "No way for the attacker to come back was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:malicious", "gap": "Whether the attacker left a way to come back is unknown. Keep monitoring the accounts and hosts." }
          ]
        }
      },
      "containment": {
        "preserve": [
          { "id": "save-view", "text": "Write down what you see now, with times in UTC: the alert, users, hosts, processes, and addresses." },
          { "id": "save-logs", "text": "Export the raw events and related logs before they expire or someone deletes them." },
          { "id": "save-host", "text": "Collect memory and a triage package from the host, if your tools and policy allow it.", "note": "Do it before any restart." },
          { "id": "save-mail", "text": "Save a copy of any message involved, with its full headers." }
        ],
        "contain": [
          { "id": "call", "text": "Tell the incident lead by phone or in person.", "note": "An attacker may read the mail and chat of an affected account." },
          { "id": "workstation", "text": "Workstation: isolate it from the network with your EDR, and leave it powered on." },
          { "id": "server", "text": "Server or domain controller: agree on it with the system owner and the incident lead first.", "note": "If isolation would stop the business, block accounts and network paths instead." },
          { "id": "account", "text": "Account: revoke its sessions, reset the password, and remove what the attacker added (MFA methods, devices, app passwords, consents, rules).", "note": "One of these alone can leave them in. If you can, disable the account until this is done." },
          { "id": "backups", "text": "Ransomware signs: isolate all affected systems at once, and protect the backups." },
          { "id": "power-off", "text": "Power off a device only if it cannot be disconnected from the network and damage is spreading.", "destroys": "Everything in memory is lost, including keys and running malware." },
          { "id": "block", "text": "Block the confirmed malicious addresses, domains, and hashes." }
        ]
      },
      "outcomes": {
        "malicious": {
          "needs": ["trigger", "ongoing", "stakes", "real", "around", "others", "reach", "entry", "foothold"],
          "actions": [
            { "id": "verify", "text": "Check that no new activity appears after containment." },
            { "id": "notify", "text": "Tell the incident lead, and ask whether legal or privacy must know." },
            { "id": "reimage", "text": "Rebuild affected hosts from a trusted image.", "destroys": "All evidence on the disk is lost. Save what you need first." },
            { "id": "close-entry", "text": "Close the way they got in." }
          ]
        },
        "benign": {
          "needs": ["trigger", "real", "history", "reason"],
          "actions": [
            { "id": "tell-owner", "text": "Ask the owner to announce this activity next time, or to record it as a change." },
            { "id": "narrow-exception", "text": "If it repeats, request an exception for this exact account, host, and action, with an end date." }
          ]
        },
        "false-positive": {
          "needs": ["trigger", "real", "history"],
          "actions": [
            { "id": "tune", "text": "Send the tuning suggestion to the owner of the rule, with this event as the example." },
            { "id": "test-tuning", "text": "Ask for a test that the changed rule still catches the bad case." }
          ]
        },
        "inconclusive": {
          "needs": ["trigger", "ongoing", "stakes", "real", "history", "reason", "baseline", "around", "others"],
          "actions": [
            { "id": "request-data", "text": "Request the missing data from whoever has it, before it expires." },
            { "id": "watch", "text": "Set up monitoring for the users, hosts, and indicators in the case." }
          ]
        }
      }
    }
  ]
});
