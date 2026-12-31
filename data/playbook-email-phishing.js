// The playbook for a phishing message. Strict JSON between the parentheses, checked by cleanPlaybook in
// js/validation.js. The comments in playbook-generic-alert.js and playbook-identity-suspicious-signin.js explain the fields.
totaltriageData('playbook-email-phishing', {
  "schemaVersion": 1,
  "playbooks": [
    {
      "id": "email.phishing",
      "title": "Phishing message",
      "about": "A reported or detected message with a harmful link, QR code, file, or request, or a click on one.",
      "version": 3,
      "reviewed": "2026-12-31",
      "match": {
        "words": [
          "phish", "phishing", "spearphishing", "spear phishing", "quishing", "smishing", "suspicious email", "suspicious message",
          "malicious email", "malicious URL", "malicious link", "malicious attachment", "reported message", "reported email", "user reported",
          "email reported", "credential harvesting", "QR code", "URL click", "clicked", "sender", "attachment", "spoof", "spoofed", "spoofing",
          "lookalike domain", "look alike domain", "device code", "DMARC", "Safe Links", "ZAP"
        ],
        "entities": ["email", "domain"]
      },
      "sources": [
        "https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-phishing",
        "https://learn.microsoft.com/en-us/defender-office-365/email-authentication-about",
        "https://learn.microsoft.com/en-us/defender-office-365/zero-hour-auto-purge",
        "https://learn.microsoft.com/en-us/defender-office-365/safe-links-about",
        "https://learn.microsoft.com/en-us/defender-office-365/remediate-malicious-email-delivered-office-365",
        "https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/",
        "https://docs.virustotal.com/docs/how-it-works",
        "https://attack.mitre.org/techniques/T1566/",
        "https://attack.mitre.org/techniques/T1566/001/",
        "https://attack.mitre.org/techniques/T1566/002/",
        "https://attack.mitre.org/techniques/T1204/004/",
        "https://www.cyber.gc.ca/en/guidance/spotting-malicious-email-messages-itsap00100",
        "https://antifraudcentre-centreantifraude.ca/report-signalez-eng.htm",
        "https://www.cyber.gc.ca/en/guidance/ransomware-how-prevent-and-recover-itsap00099"
      ],
      "start": "trigger",
      "steps": {
        "trigger": {
          "level": 1,
          "sameAs": "generic.alert/trigger",
          "title": "What made it fire",
          "ask": "What exactly made this rule fire, or what did the user report?",
          "why": "A filter verdict, a clicked link, and a user report are three different starting points. Each one leaves other facts open.",
          "how": [
            "Open the rule or the report. Did a sender, a link, a file, a click, or a person raise it?",
            "Find the message in the mail logs. Write down its Message-ID, sender, subject, recipients, and the delivery time in UTC.",
            "Write down what the mail system did with it: delivered, junk, quarantined, or taken out later.",
            "Add the sender, links, file hashes, and recipients under Entities."
          ],
          "traps": [
            "The alert time can be the click or the report. The message may have arrived days earlier.",
            "A user report proves only that someone found it odd. No report does not mean that nobody clicked."
          ],
          "fields": ["alertTitle", "alertSource", "alertTime", "behavior", "logic", "rawEvent", "entities"],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["email", "domain"], "lookFor": "The message in the alert: its ID, its delivery result, and the time." }
          ],
          "answers": [
            { "id": "known", "label": "I can say which event and which condition matched", "go": "ongoing", "finding": "The message and the condition or report that raised the alert are identified." },
            { "id": "partly", "label": "I have the event, but the rule logic is hidden", "go": "ongoing", "finding": "The message is identified. The filter logic is not visible, so why it matched is inferred.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "ongoing", "gap": "What made the rule fire is unknown. Ask the mail team for the message and the filter verdict." }
          ]
        },
        "ongoing": {
          "level": 1,
          "sameAs": "generic.alert/ongoing",
          "title": "Still happening?",
          "ask": "Is it still happening, or has it been stopped?",
          "why": "While copies sit in mailboxes, every minute can bring another click. An account that was given away may already be in use.",
          "how": [
            "Check whether messages from this sender, or with this link, are still arriving.",
            "Check for clicks that are newer than the alert.",
            "Check whether the mail system took delivered copies out again, and when."
          ],
          "traps": [
            "\"Remediated\" can mean that the message was moved after someone had already used the link.",
            "Taking a message away does nothing about a password that was already typed in."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.url.clicks", "label": "Who clicked a URL", "use": ["domain"], "lookFor": "Clicks after the alert time." }
          ],
          "answers": [
            { "id": "active", "label": "Yes, it is happening now", "go": "stakes", "finding": "The campaign or its follow-up was still in progress at the time of the check.", "urgent": ["active"] },
            { "id": "blocked", "label": "It was blocked before it took effect", "go": "stakes", "finding": "The message was blocked before it took effect." },
            { "id": "stopped", "label": "It happened and has stopped, or was remediated", "go": "stakes", "finding": "The message was delivered, and the activity has stopped or was remediated." },
            { "id": "unknown", "label": "Can't tell", "go": "stakes", "gap": "Whether the activity is still in progress is unknown. Treat it as in progress until a source shows otherwise." }
          ]
        },
        "stakes": {
          "level": 1,
          "sameAs": "generic.alert/stakes",
          "title": "What is at stake",
          "ask": "Does it involve something that cannot wait?",
          "why": "One administrator or finance clerk among the recipients changes the priority of the whole case.",
          "how": [
            "Look up the roles of the recipients who opened or clicked first. Then look at the rest.",
            "Check for assistants, finance, HR, and administrators. They are frequent targets.",
            "If more than one answer applies, pick the most serious one and tick the others under Urgent."
          ],
          "traps": [
            "A shared mailbox or a mailing list hides the real recipients. Find out who reads it.",
            "A message sent to only one important person deserves more time than one sent to thousands."
          ],
          "answers": [
            { "id": "ransomware", "label": "Ransomware signs", "go": "message", "finding": "Signs of ransomware are present.", "urgent": ["ransomware"] },
            { "id": "privileged", "label": "A privileged account or a critical system", "go": "message", "finding": "A privileged account or a critical system is involved.", "urgent": ["privileged"] },
            { "id": "sensitive", "label": "Sensitive data was accessed", "go": "message", "finding": "Sensitive data was accessed.", "urgent": ["sensitive"] },
            { "id": "none", "label": "I checked, and none of these", "go": "message", "finding": "No privileged account, critical system, ransomware sign, or sensitive data is involved." },
            { "id": "unknown", "label": "Can't tell", "go": "message", "gap": "The roles of the recipients are unknown. Ask the identity team." }
          ]
        },
        "message": {
          "level": 1,
          "title": "The original message",
          "ask": "Do you have the original message with its full headers?",
          "why": "A screenshot shows what the sender wants you to see. The headers show where the message came from.",
          "how": [
            "Export the message as a file from the mail system or the quarantine, with full headers.",
            "If a user has it, ask them to report it with the report button, or to attach it to a new message. Normal forwarding replaces the headers.",
            "Open it only as text or in an isolated viewer. Do not load images."
          ],
          "traps": [
            "Loading a remote image can tell the sender that the address is read.",
            "A forwarded copy shows the headers of the colleague who forwarded it."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["email"], "lookFor": "The Message-ID and where the message is now." }
          ],
          "answers": [
            { "id": "original", "label": "Yes, the original with headers", "go": "sender", "finding": "The original message was obtained with its full headers." },
            { "id": "copy", "label": "Only a screenshot, a forwarded copy, or log entries", "go": "sender", "finding": "Only a copy or log entries were available, so the sender checks rest on incomplete data." },
            { "id": "unknown", "label": "Can't tell", "go": "sender", "gap": "The original message was not available, so its origin could not be checked." }
          ]
        },
        "sender": {
          "level": 1,
          "title": "Who really sent it",
          "ask": "Is the sender who they claim to be?",
          "why": "A forged name, a look-alike domain, and a real but stolen mailbox need different answers. The last one passes every technical check.",
          "how": [
            "Compare the display name, the From address, the Reply-To address, and the address behind them. Read the domain letter by letter.",
            "Read the SPF, DKIM, and DMARC results in the Authentication-Results header that your own mail system added.",
            "Look up the age and the owner of the sender's domain.",
            "Check whether this sender has written to your organization before, and about what."
          ],
          "traps": [
            "SPF, DKIM, and DMARC passing shows which domain sent it, not that the domain is honest. Attackers set them up for their own domains.",
            "A failure alone is not proof either. Forwarding and mailing lists break SPF.",
            "A known partner with a real history can be a stolen mailbox. Look for a sudden change of topic, bank details, or link."
          ],
          "tools": [
            { "app": "totalosint", "label": "Look up the sender", "use": ["domain", "email", "ip"], "lookFor": "The age and owner of the domain, and reports about it." },
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["email", "domain"], "lookFor": "Earlier messages from this sender or domain." }
          ],
          "vendor": [
            "Microsoft 365: compauth in the Authentication-Results header is Microsoft's combined result. It can fail although SPF passes, because SPF checks an address that the user does not see."
          ],
          "answers": [
            { "id": "fake", "label": "No: a forged name, a forged address, or a look-alike domain", "go": "content", "finding": "The sender is not who the message claims: the name, the address, or the domain is forged or a look-alike." },
            { "id": "misused", "label": "A real mailbox or service, but the message does not fit it", "go": "content", "finding": "The message came from a real mailbox or service, but does not fit it. The mailbox may be stolen, or the service misused." },
            { "id": "real", "label": "Yes, and the message fits the sender", "go": "content", "finding": "The sender is verified, and the message fits earlier contact." },
            { "id": "unknown", "label": "Can't tell", "go": "content", "gap": "Who sent the message could not be checked." }
          ]
        },
        "content": {
          "level": 1,
          "title": "What it wants",
          "ask": "What does the message want the recipient to do?",
          "why": "The request decides what to look for next: a sign-in, a program, or a payment.",
          "how": [
            "Read the whole message, also the text in images and attachments.",
            "List every link, QR code, phone number, and file. Compare the visible text of a link with its real target.",
            "If it asks for several things, choose the most harmful one."
          ],
          "traps": [
            "A QR code moves the victim to a private phone, where your logs may show nothing.",
            "A link to a real sign-in page can still be an attack: the message asks the user to enter a code there, or to accept an app.",
            "A message with only a phone number leads the victim to install a remote access tool."
          ],
          "vendor": [
            "ATT&CK: T1566.001 Spearphishing Attachment, T1566.002 Spearphishing Link. The link technique includes device code phishing and app consent.",
            "ATT&CK: T1204.004, Malicious Copy and Paste, covers fake error or CAPTCHA pages that have the user paste a command (\"ClickFix\")."
          ],
          "answers": [
            { "id": "signin", "label": "Sign in, enter a code, or accept an app", "go": "statement", "finding": "The message tries to get a sign-in, a code, or consent to an app." },
            { "id": "run", "label": "Open a file, paste a command, or install something", "go": "statement", "finding": "The message tries to make the recipient run something." },
            { "id": "money", "label": "Pay, change bank details, or send data, without a link or file", "go": "playbook:email.bec", "else": "statement", "finding": "The message asks for a payment, a change of bank details, or data." },
            { "id": "harmless", "label": "Nothing harmful that I can find", "go": "statement", "finding": "The message holds no harmful request that was recognized." },
            { "id": "unknown", "label": "Can't tell", "go": "statement", "gap": "What the message wants is unclear, for example because the content is missing." }
          ]
        },
        "statement": {
          "level": 1,
          "sameAs": "generic.alert/statement",
          "title": "Testable statement",
          "record": false,
          "ask": "Can you state what happened in a way that can be tested?",
          "why": "\"It looks like phishing\" says nothing about harm. The statement names what the message wanted, and what you would see if it worked.",
          "how": [
            "Write: this sender sent this message to these people at this time, to get them to do this.",
            "If malicious, expect some of these: a new domain, a copied sign-in page, the same message to other people, a strange sign-in or a new program after a click.",
            "If harmless, expect: a known sender with a history, a target page that belongs to them, and a recipient who was waiting for it."
          ],
          "traps": [
            "Clumsy language proves nothing. Real companies write bad messages, and attackers write good ones."
          ],
          "fields": ["statement", "ifMalicious", "ifBenign"],
          "answers": [
            { "id": "written", "label": "Yes, it is written down", "go": "artifact", "finding": "A testable statement was written, with the evidence expected for each explanation." },
            { "id": "unknown", "label": "Can't tell", "go": "artifact", "gap": "The evidence did not allow a testable statement yet. Come back to it after the next checks." }
          ]
        },
        "artifact": {
          "level": 1,
          "title": "The link or file",
          "ask": "What do the link and the file turn out to be?",
          "why": "This is the strongest evidence in most cases, and it gives you the indicators to search for.",
          "how": [
            "Look up the domain, the URL, and the file hash first. Then open them only in an isolated sandbox, never on your own computer.",
            "Follow the link to its last page. Note every address on the way.",
            "Compare the last page with the real one: does the domain belong to the company that it shows?",
            "For a file, note its real type, and what it starts or contacts."
          ],
          "traps": [
            "Links often carry the address of the recipient. Opening one can confirm that the mailbox is read, or use up a one-time link.",
            "Phishing pages show a harmless page to scanners, to other countries, or on a second visit. \"Clean\" can mean \"hidden from me\".",
            "A link to a well-known file sharing or form service can hold the bad page one click further.",
            "Uploading a file to a public service shares it with others. Search by hash instead."
          ],
          "tools": [
            { "app": "totalosint", "label": "Look up indicators", "use": ["domain", "hash", "ip"], "lookFor": "The age of the domain, earlier reports, and pages with the same look." }
          ],
          "coverage": "The link was followed to its last page and the file was run in a sandbox, not only looked up",
          "answers": [
            { "id": "bad", "label": "A fake sign-in page, malware, or another known threat", "go": "history", "finding": "The link or file is harmful: a fake sign-in page, malware, or another known threat." },
            { "id": "clean", "label": "Nothing bad was found", "go": "history", "finding": "No harmful content was found behind the link or in the file.", "absence": true },
            { "id": "gone", "label": "The page is gone, blocked, or needs something I do not have", "go": "history", "finding": "The content could no longer be seen, so it is assumed to have been harmful.", "assumption": true },
            { "id": "nothing", "label": "There is no link and no file", "go": "history", "finding": "The message holds no link and no file." },
            { "id": "unknown", "label": "Can't tell", "go": "history", "gap": "The link or file could not be examined." }
          ]
        },
        "history": {
          "level": 1,
          "sameAs": "generic.alert/history",
          "title": "Seen before?",
          "ask": "Has this fired before for the same sender, link, or recipient?",
          "why": "Campaigns come in waves. An earlier case can already hold the verdict, or show who clicked last week.",
          "how": [
            "Search the SIEM and SOAR for earlier alerts on the sender, the domain, and the recipients.",
            "Search the mail logs for the same subject, sender domain, and link in the last 30 days.",
            "Search tickets and announcements for a phishing exercise, a new supplier, or a mailing.",
            "Read on what evidence the earlier case was closed."
          ],
          "traps": [
            "An earlier \"spam\" may have been closed without anyone looking for clicks.",
            "A real supplier's earlier harmless messages do not clear today's message."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["email", "domain"], "lookFor": "Older messages from the same sender, or with the same subject." }
          ],
          "coverage": "The search covered the SIEM or SOAR and the ticket system, for at least the last 30 days",
          "answers": [
            { "id": "same", "label": "Yes, and the old conclusion was well founded and fits this case", "go": "confirm", "finding": "The same sender or message was seen before. The earlier conclusion was based on evidence and fits this case." },
            { "id": "doubtful", "label": "Yes, but the old conclusion is weak or does not fit", "go": "confirm", "finding": "The same sender or message was seen before, but the earlier conclusion is not well supported or does not fit this case." },
            { "id": "none", "label": "Nothing found", "go": "confirm", "finding": "No earlier alert or case was found for this sender, link, or recipient.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "confirm", "gap": "Past alerts and tickets could not be searched." }
          ]
        },
        "confirm": {
          "level": 1,
          "title": "Known and expected?",
          "ask": "Did someone who would know confirm that the message is legitimate?",
          "why": "Phishing exercises, mailings, and new suppliers cause many reports. A confirmation closes the case, and a guess does not.",
          "how": [
            "For an exercise, ask the person who runs it. Compare the sender, the link, and the time with their list.",
            "For a supplier or a colleague, call a number that you already have. Do not use the contact details in the message.",
            "Ask about this exact message, not about the company in general."
          ],
          "traps": [
            "A reply from the same mailbox is not a confirmation. The attacker answers too.",
            "An exercise and a real attack can run on the same day. Match the exact link."
          ],
          "answers": [
            { "id": "exercise", "label": "Yes, it is an authorized phishing exercise", "go": "outcome:benign", "finding": "The message belongs to an authorized phishing exercise. The person who runs it confirmed the sender, link, and time." },
            { "id": "legitimate", "label": "Yes, a real and wanted message", "go": "outcome:false-positive", "finding": "The message is legitimate. The sender confirmed it through a separate channel." },
            { "id": "no", "label": "No, or the sender denies it", "go": "delivered", "finding": "Nobody confirmed the message as legitimate." },
            { "id": "unknown", "label": "Can't tell", "go": "delivered", "gap": "Nobody who could confirm the message has answered yet." }
          ]
        },
        "delivered": {
          "level": 1,
          "title": "Did it arrive?",
          "ask": "Did the message reach a mailbox?",
          "why": "A blocked message needs a search for its siblings. A delivered one needs a search for victims.",
          "how": [
            "Read the final place of the message for every recipient: inbox, junk, quarantine, or rejected.",
            "If it was taken out later, note how long it was there.",
            "Check shared mailboxes, mailing lists, and forwarding to outside addresses."
          ],
          "traps": [
            "Junk counts as delivered. Users open the junk folder and click there.",
            "An action in the alert can cover one recipient, while other copies were delivered."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.recipients", "label": "Who else got this message", "use": ["email", "domain"], "lookFor": "The delivery result for each recipient." }
          ],
          "vendor": [
            "Microsoft 365: zero-hour auto purge (ZAP) can take a message out after delivery. It looks only at the last 48 hours, and only at Exchange Online mailboxes."
          ],
          "answers": [
            { "id": "yes", "label": "Yes, at least one copy was delivered, also if it was taken out later", "go": "recipients", "finding": "At least one copy was delivered to a mailbox." },
            { "id": "no", "label": "No, every copy was blocked", "go": "variants", "finding": "Every known copy was blocked or quarantined before delivery." },
            { "id": "unknown", "label": "Can't tell", "go": "recipients", "gap": "Whether the message was delivered is unknown. Continue as if it was." }
          ]
        },
        "variants": {
          "level": 1,
          "title": "Did a variant get through?",
          "ask": "Did another message of the same campaign get through?",
          "why": "Filters stop the copy they know. The next one may have a new sender, subject, or link.",
          "how": [
            "Search delivered mail for the same sender domain, sending address, subject pattern, file name, and link target.",
            "Search several days around the blocked message, not only the same hour.",
            "Check web logs for visits to the domain. A blocked message does not mean that nobody has the link."
          ],
          "traps": [
            "Subjects and senders are often different for each recipient. Search for what stays the same, such as the link domain."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["domain", "email"], "lookFor": "Delivered messages with the same domain, subject pattern, or file name." },
            { "app": "totalhunt", "recipe": "network.dns.by-domain", "label": "DNS lookups for a domain", "use": ["domain"], "lookFor": "Devices that looked up the domain." }
          ],
          "coverage": "The search covered delivered mail for all recipients, for several days around the blocked message",
          "answers": [
            { "id": "yes", "label": "Yes, at least one was delivered", "go": "recipients", "finding": "Another message of the same campaign was delivered." },
            { "id": "none", "label": "None found", "go": "stopped", "finding": "No delivered message of the same campaign was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "stopped", "gap": "Whether a variant was delivered could not be checked." }
          ]
        },
        "stopped": {
          "level": 1,
          "title": "What was blocked",
          "ask": "What was the blocked message?",
          "why": "The verdict still counts when nothing happened. A real attack goes into the statistics, and a wrong block has to be corrected.",
          "how": [
            "Read your statement again, and compare it with the sender, the content, and the link.",
            "Ask whether the recipient is waiting for a message that never came."
          ],
          "traps": [
            "\"It was blocked, so it was bad\" is circular. The filter may be what was wrong."
          ],
          "answers": [
            { "id": "attack", "label": "An attack that was stopped", "go": "outcome:malicious", "finding": "The blocked message was an attack, and no copy was delivered." },
            { "id": "legitimate", "label": "A legitimate or merely unwanted message", "go": "outcome:false-positive", "finding": "The blocked message was not an attack." },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:inconclusive", "gap": "What the blocked message was could not be decided." }
          ]
        },
        "recipients": {
          "level": 2,
          "title": "Who else got it?",
          "ask": "Who else got this message or a variant?",
          "why": "The person who reported it is rarely the only one who got it. The others may have clicked and said nothing.",
          "how": [
            "Search by Message-ID first. Then widen: sender, sender domain, subject pattern, link domain, and file hash.",
            "Resolve mailing lists and shared mailboxes into people.",
            "Add every recipient of a delivered copy under Entities."
          ],
          "traps": [
            "A search for the exact sender or subject misses the variants.",
            "Copies that colleagues forwarded have a new Message-ID and a trusted sender."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.recipients", "label": "Who else got this message", "use": ["email", "domain"], "lookFor": "Every delivered copy, also with another sender or subject." },
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["email"], "lookFor": "Copies that were forwarded inside the organization." }
          ],
          "coverage": "The search covered all mailboxes, and used the link or file as well as the sender and subject",
          "answers": [
            { "id": "many", "label": "Yes, others got it too", "go": "interaction", "finding": "Other people received the same message or a variant." },
            { "id": "one", "label": "No, only this recipient", "go": "interaction", "finding": "No other recipient of this message or a variant was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "interaction", "gap": "Who else received the message could not be checked." }
          ]
        },
        "interaction": {
          "level": 2,
          "title": "What did they do?",
          "ask": "What did the recipients do with it?",
          "why": "This decides whether you clean up a message or handle a break-in.",
          "how": [
            "Check the click logs and the web logs for the link domain, for every recipient.",
            "Call the people who clicked. Ask what they saw, what they typed, and whether they approved a prompt or entered a code.",
            "Ask without blame. People who fear trouble leave things out.",
            "Choose the most serious answer that applies to anyone, and write down who did what."
          ],
          "traps": [
            "Security tools open links by themselves, often seconds after delivery. Check the address and the browser before you call it a click.",
            "A click from a private phone is not in your logs. Only the person can tell you.",
            "\"I closed it right away\" can still include a typed password. Ask directly."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.url.clicks", "label": "Who clicked a URL", "use": ["domain", "user"], "lookFor": "Who opened the link, when, and whether it was allowed." },
            { "app": "totalhunt", "recipe": "endpoint.network.by-indicator", "label": "Devices that contacted an address or domain", "use": ["domain", "ip"], "lookFor": "Visits to the link domain that did not start in the mail program." },
            { "app": "totalhunt", "recipe": "endpoint.file.by-hash", "label": "Where a file hash has been seen", "use": ["hash"], "lookFor": "Devices where the attachment was saved." }
          ],
          "vendor": [
            "Microsoft 365: a Safe Links warning page does not always stop the user. The policy decides whether they can continue to the site."
          ],
          "coverage": "Click or web logs cover every recipient since delivery, and the people who clicked were asked",
          "answers": [
            { "id": "credentials", "label": "Someone typed a password, entered a code, approved a prompt, or accepted an app", "go": "aftermath", "finding": "At least one recipient gave away a sign-in: a password, a code, an approved prompt, or consent to an app.", "urgent": ["active"] },
            { "id": "ran", "label": "Someone opened the file, pasted a command, or installed something", "go": "aftermath", "finding": "At least one recipient ran something that the message led to.", "urgent": ["active"] },
            { "id": "clicked", "label": "Someone clicked, and says that nothing more happened", "go": "aftermath", "finding": "At least one recipient opened the link. That nothing more happened rests on what they said.", "assumption": true },
            { "id": "replied", "label": "Someone only replied", "go": "aftermath", "finding": "At least one recipient replied to the message." },
            { "id": "none", "label": "No interaction found", "go": "aftermath", "finding": "No click, reply, or opened file was found for any recipient.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "aftermath", "gap": "What the recipients did could not be checked. Treat the ones who got the message as possible victims." }
          ]
        },
        "aftermath": {
          "level": 2,
          "title": "What happened next?",
          "ask": "Is there activity after the message that the user did not cause?",
          "why": "People forget, or do not notice. The logs show whether the attacker got what they wanted.",
          "how": [
            "For each person who may have interacted, search sign-ins from the delivery time on: new addresses, devices, and apps.",
            "Look for a new MFA method, app consent, or inbox rule.",
            "On their computer, look for programs started by the mail program, the browser, or an opened archive.",
            "Add the important events to the timeline, in UTC."
          ],
          "traps": [
            "A stolen session needs no failed sign-in and no new MFA prompt.",
            "Attackers may wait for days before they use a password. Quiet today is not a final answer."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.signin.overview", "label": "A user's sign-ins", "use": ["user"], "lookFor": "Sign-ins after the click, from a new address or device." },
            { "app": "totalhunt", "recipe": "identity.account.changes", "label": "MFA, password, and role changes", "use": ["user"], "lookFor": "A new MFA method or device after the click." },
            { "app": "totalhunt", "recipe": "identity.app.consent", "label": "App consents and new app credentials", "use": ["user"], "lookFor": "An app that was accepted after the click." },
            { "app": "totalhunt", "recipe": "endpoint.process.tree", "label": "A process, its parents, and its children", "use": ["host"], "lookFor": "Programs started by the mail program, the browser, or a script." }
          ],
          "vendor": [
            "Canada: the Cyber Centre's advice for staff who opened something harmful is to disconnect and power off the device. Its ransomware guide says to leave an isolated device on, because that keeps evidence. With a response team, isolate it and leave it on."
          ],
          "coverage": "Sign-in and endpoint logs cover every person who may have interacted, from delivery until now",
          "answers": [
            { "id": "signin", "label": "Yes, on an account", "go": "verdict", "finding": "Activity after the message shows that someone else used an account.", "urgent": ["active"] },
            { "id": "host", "label": "Yes, on a computer", "go": "verdict", "finding": "Activity after the message shows that something harmful ran on a computer.", "urgent": ["active"] },
            { "id": "both", "label": "Yes, on both", "go": "verdict", "finding": "Activity after the message shows misuse of an account and something harmful on a computer.", "urgent": ["active"] },
            { "id": "none", "label": "Nothing found", "go": "verdict", "finding": "No suspicious activity after the message was found on accounts or computers.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "verdict", "gap": "What happened after the message could not be checked." }
          ]
        },
        "verdict": {
          "level": 2,
          "title": "What the evidence supports",
          "record": false,
          "ask": "Read your statement again. What does the evidence support?",
          "why": "\"Phishing\" and \"unwanted advertising\" lead to different work. The verdict decides what is taken out of all mailboxes.",
          "how": [
            "Compare the evidence with both lists: what you expected if malicious, and if harmless.",
            "Name the one or two facts that decide it, such as a copied sign-in page.",
            "If it is an attack, continue with level 3, also if nobody clicked. The copies are still there."
          ],
          "traps": [
            "No click found is not the same as harmless. It describes the effect, not the message.",
            "Spam is unwanted, but it is not an attack. Check that the link does not ask for a password."
          ],
          "answers": [
            { "id": "malicious", "label": "An attack", "go": "removal", "finding": "The evidence supports a phishing message." },
            { "id": "benign", "label": "An authorized exercise or test", "go": "outcome:benign", "finding": "The evidence supports an authorized exercise or test." },
            { "id": "unwanted", "label": "Unwanted or legitimate mail, but not an attack", "go": "outcome:false-positive", "finding": "The evidence supports unwanted or legitimate mail, not an attack." },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:inconclusive", "gap": "The evidence does not separate the possible explanations." }
          ]
        },
        "removal": {
          "level": 3,
          "title": "All copies gone?",
          "ask": "Are all delivered copies out of the mailboxes?",
          "why": "A message that stays will be opened again, sometimes weeks later.",
          "how": [
            "Save one original copy as evidence first.",
            "Take out every copy that you found, with the variants and the forwarded copies.",
            "Block the sender, the link domain, and the file. Check first that the domain is not a shared service that others need.",
            "Search again after the action, and count what is left."
          ],
          "traps": [
            "A deleted message can often be restored by the user. Choose the action that prevents it.",
            "Mail that was forwarded outside, or saved as a file, is out of reach. Tell those people."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.recipients", "label": "Who else got this message", "use": ["email", "domain"], "lookFor": "Copies that are still in a mailbox after the action." }
          ],
          "vendor": [
            "Microsoft 365: after a soft delete, the user can still recover the message. A hard delete purges it, and only an administrator can recover it, with single item recovery."
          ],
          "answers": [
            { "id": "done", "label": "Yes, and a second search confirms it", "go": "campaign", "finding": "All delivered copies were taken out, and a second search found none." },
            { "id": "partly", "label": "No, some copies are left or out of reach", "go": "campaign", "finding": "Some delivered copies are still in mailboxes or out of reach." },
            { "id": "unknown", "label": "Can't tell", "go": "campaign", "gap": "Whether delivered copies are left is unknown." }
          ]
        },
        "campaign": {
          "level": 3,
          "title": "The rest of the campaign",
          "ask": "Does the attacker use more domains, pages, or channels against you?",
          "why": "One domain is quick to replace. The pattern behind it helps you find the next one before a user does.",
          "how": [
            "List what stays the same: page design, path in the link, registration date, hosting, sender service, file name.",
            "Search mail, web, and DNS logs for that pattern.",
            "Ask the recipients about calls, text messages, and chat messages on the same topic.",
            "If your brand or a partner was copied, tell the owner and the host of the page."
          ],
          "traps": [
            "Many harmless sites can share one hosting address. A shared address alone does not connect them."
          ],
          "tools": [
            { "app": "totalosint", "label": "Look up indicators", "use": ["domain", "ip"], "lookFor": "Other domains with the same registration, address, or page." },
            { "app": "totalhunt", "recipe": "network.dns.by-domain", "label": "DNS lookups for a domain", "use": ["domain"], "lookFor": "Lookups of related domains." }
          ],
          "vendor": [
            "Canada: phishing can be reported to the Canadian Centre for Cyber Security and to the Canadian Anti-Fraud Centre (reportcyberandfraud.canada.ca). If the message is criminal, also tell the local police, and keep the original."
          ],
          "coverage": "Mail and web or DNS logs were searched for the pattern, not only for the known domain",
          "answers": [
            { "id": "more", "label": "Yes, more was found", "go": "follow", "finding": "More domains, pages, or channels of the same attacker were found." },
            { "id": "none", "label": "No more was found", "go": "follow", "finding": "No other domain, page, or channel of the same attacker was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "follow", "gap": "Whether the attacker uses more domains or channels could not be checked." }
          ]
        },
        "follow": {
          "level": 3,
          "title": "What comes next",
          "ask": "Which follow-up needs its own investigation?",
          "why": "The message is handled. An account or a computer that was reached is a new case with its own questions.",
          "how": [
            "Read the answers about what the recipients did, and what happened next.",
            "If several apply, take the account first, because it can be used from anywhere. Come back for the rest.",
            "Record each affected person and device under Entities. They stay in the case."
          ],
          "traps": [
            "\"The password was changed\" does not finish it. Sessions, MFA methods, and rules can remain."
          ],
          "answers": [
            { "id": "account", "label": "An account: a sign-in, a code, or an app was given away", "go": "playbook:identity.suspicious-signin", "else": "outcome:malicious", "finding": "An account may be in the hands of the attacker and needs its own investigation.", "urgent": ["active"] },
            { "id": "computer", "label": "A computer: something was opened or run", "go": "playbook:endpoint.malware", "else": "outcome:malicious", "finding": "A computer may be infected and needs its own investigation.", "urgent": ["active"] },
            { "id": "payment", "label": "A payment, bank details, or data were given to the attacker", "go": "playbook:email.bec", "else": "outcome:malicious", "finding": "A payment, bank details, or data may have gone to the attacker, which needs its own investigation." },
            { "id": "nothing", "label": "None, or it was already investigated in this case", "go": "outcome:malicious", "finding": "No account, computer, or payment is left to investigate." },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:malicious", "gap": "Whether an account or a computer was reached is unknown. Reset the passwords of the people who clicked." }
          ]
        }
      },
      "containment": {
        "preserve": [
          { "id": "save-original", "text": "Save one original message with its full headers, before any copy is taken out." },
          { "id": "save-page", "text": "Save a picture of the page behind the link, and note its address and the time.", "note": "These pages disappear within hours." },
          { "id": "save-clicks", "text": "Export the delivery and click logs for all recipients." }
        ],
        "contain": [
          { "id": "take-out-mail", "text": "Take every delivered copy out of the mailboxes, with the variants.", "destroys": "The copies are evidence. Save one original first." },
          { "id": "block-link", "text": "Block the link domain, the sender, and the file.", "note": "Check first that it is not a shared service that others need." },
          { "id": "secure-account", "text": "Anyone who typed a password, entered a code, or approved a prompt: revoke the sessions, reset the password, and check MFA methods, app consents, and inbox rules.", "note": "One of these alone can leave the attacker in." },
          { "id": "isolate-computer", "text": "Anyone who ran something: isolate the computer from the network, and leave it powered on.", "note": "For a server, agree on it with the owner first." },
          { "id": "warn-users", "text": "Warn the recipients through another channel than mail, and tell them what to do if they clicked." }
        ]
      },
      "outcomes": {
        "malicious": {
          "needs": ["trigger", "ongoing", "stakes", "message", "sender", "content", "artifact", "delivered", "recipients", "interaction", "aftermath", "removal", "campaign", "follow"],
          "branches": [
            { "step": "recipients", "needs": ["trigger", "ongoing", "stakes", "message", "sender", "content", "artifact", "delivered", "recipients", "interaction", "aftermath", "removal", "campaign", "follow"] },
            { "step": "stopped", "needs": ["trigger", "stakes", "message", "sender", "content", "artifact", "delivered", "variants", "stopped"] }
          ],
          "actions": [
            { "id": "report-phish", "text": "Report the message and the page to your mail provider and to the company that was copied." },
            { "id": "watch-clickers", "text": "Watch the accounts of everyone who clicked for at least two weeks." },
            { "id": "thank-reporter", "text": "Thank the person who reported it.", "note": "Reports are your fastest detection." },
            { "id": "close-gap", "text": "Find out why the filter let it through, and correct the rule or the exception." }
          ]
        },
        "benign": {
          "needs": ["trigger", "sender", "content", "confirm"],
          "actions": [
            { "id": "exercise-list", "text": "Ask the exercise team to share the senders, links, and dates with the analysts in advance." },
            { "id": "tell-reporter", "text": "Tell the person who reported it that they did the right thing." }
          ]
        },
        "false-positive": {
          "needs": ["trigger", "message", "sender", "content", "artifact"],
          "actions": [
            { "id": "release", "text": "Release the message if it was held, and tell the recipient." },
            { "id": "tune-filter", "text": "Send the owner of the filter this message, and the exact condition that was wrong.", "note": "Avoid an exception for a whole domain." }
          ]
        },
        "inconclusive": {
          "needs": ["trigger", "ongoing", "stakes", "message", "sender", "content", "artifact", "history", "confirm", "delivered", "recipients", "interaction", "aftermath"],
          "branches": [
            { "step": "recipients", "needs": ["trigger", "ongoing", "stakes", "message", "sender", "content", "artifact", "history", "confirm", "delivered", "recipients", "interaction", "aftermath"] },
            { "step": "stopped", "needs": ["trigger", "stakes", "message", "sender", "content", "artifact", "history", "confirm", "delivered", "variants", "stopped"] }
          ],
          "actions": [
            { "id": "treat-bad", "text": "Take the copies out of the mailboxes anyway, if nobody needs the message.", "destroys": "The copies are evidence. Save one original first." },
            { "id": "reset-clickers", "text": "Reset the password and revoke the sessions of anyone who may have typed a password." },
            { "id": "ask-mail-team", "text": "Request the original message and the click logs from the mail team, before they expire." }
          ]
        }
      }
    }
  ]
});
