// The playbook for payment fraud by email. Strict JSON between the parentheses, checked by cleanPlaybook in
// js/validation.js. The comments in playbook-generic-alert.js and playbook-identity-suspicious-signin.js explain the fields.
totaltriageData('playbook-email-bec', {
  "schemaVersion": 1,
  "playbooks": [
    {
      "id": "email.bec",
      "title": "Payment fraud by email (BEC)",
      "about": "A false invoice, changed bank details, a request in the name of a director, or a salary redirect. Often called business email compromise.",
      "version": 3,
      "reviewed": "2026-12-31",
      "match": {
        "words": [
          "BEC", "business email compromise", "email account compromise", "invoice", "payment", "wire transfer", "bank transfer",
          "bank details", "bank account", "change of bank", "payroll", "salary", "direct deposit", "gift card", "gift cards", "CEO fraud",
          "impersonation", "impersonated", "vendor fraud", "supplier fraud", "invoice fraud", "fraud", "W-2", "remittance", "inbox rule",
          "forwarding rule", "mail forwarding", "mailbox rule"
        ],
        "entities": ["email"]
      },
      "sources": [
        "https://www.ic3.gov/PSA/2024/PSA240911",
        "https://www.ic3.gov/CrimeInfo/BEC",
        "https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account",
        "https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts",
        "https://learn.microsoft.com/en-us/defender-office-365/email-authentication-about",
        "https://attack.mitre.org/techniques/T1657/",
        "https://attack.mitre.org/techniques/T1586/002/",
        "https://attack.mitre.org/techniques/T1583/001/",
        "https://attack.mitre.org/techniques/T1114/003/",
        "https://attack.mitre.org/techniques/T1564/008/",
        "https://attack.mitre.org/techniques/T1534/",
        "https://rcmp.ca/en/federal-policing/cybercrime/cyber-features/business-email-compromise",
        "https://antifraudcentre-centreantifraude.ca/report-signalez-eng.htm",
        "https://www.priv.gc.ca/en/privacy-topics/privacy-for-businesses/privacy-breaches-at-your-business/gd_pb_201810/",
        "https://www.legisquebec.gouv.qc.ca/en/document/cs/p-39.1"
      ],
      "start": "trigger",
      "steps": {
        "trigger": {
          "level": 1,
          "sameAs": "generic.alert/trigger",
          "title": "What made it fire",
          "ask": "What exactly made this rule fire, or what did someone report?",
          "why": "The case can start with a strange request, a new inbox rule, or a supplier who asks for money that was already paid. Each one shows another part of the fraud.",
          "how": [
            "Write down who noticed it, when, and what they saw.",
            "For an alert, open the rule: did it match a name, a look-alike domain, a word such as \"invoice\", or a mailbox change?",
            "Write down the request: who should do what, by when, and to which account.",
            "Add the sender, the recipient, and the domains under Entities. Leave full bank account numbers out."
          ],
          "traps": [
            "The report can come weeks after the first message. The alert time is not the start of the fraud.",
            "\"The boss's mailbox was hacked\" is a guess. Often only the name was copied."
          ],
          "fields": ["alertTitle", "alertSource", "alertTime", "behavior", "logic", "rawEvent", "entities"],
          "answers": [
            { "id": "known", "label": "I can say which event and which condition matched", "go": "ongoing", "finding": "The request or event, and what raised the alert, are identified." },
            { "id": "partly", "label": "I have the event, but the rule logic is hidden", "go": "ongoing", "finding": "The request or event is identified. The rule logic is not visible, so why it matched is inferred.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "ongoing", "gap": "What raised the alert is unknown. Ask the person who reported it, or the mail team." }
          ]
        },
        "ongoing": {
          "level": 1,
          "sameAs": "generic.alert/ongoing",
          "title": "Still happening?",
          "ask": "Is it still happening, or has it been stopped?",
          "why": "The fraud runs until the money has moved. If somebody is still answering the attacker, you can still stop it.",
          "how": [
            "Ask whether anyone is still in contact with the sender, by mail, phone, or chat.",
            "Look for messages in the same conversation that are newer than the alert.",
            "Ask the finance team to pause payments that this request touches."
          ],
          "traps": [
            "Asking the attacker for more time by mail is fine. Telling them that you noticed is not.",
            "One stopped payment does not end it. The next invoice may already carry the new account number."
          ],
          "answers": [
            { "id": "active", "label": "Yes, it is happening now", "go": "payment", "finding": "The fraud was still in progress at the time of the check.", "urgent": ["active"] },
            { "id": "blocked", "label": "It was blocked before it took effect", "go": "payment", "finding": "The request was blocked or refused before it took effect." },
            { "id": "stopped", "label": "It happened and has stopped, or was remediated", "go": "payment", "finding": "The request reached someone, and the activity has stopped or was remediated." },
            { "id": "unknown", "label": "Can't tell", "go": "payment", "gap": "Whether the activity is still in progress is unknown. Treat it as in progress until a source shows otherwise." }
          ]
        },
        "payment": {
          "level": 1,
          "title": "The money first",
          "ask": "Has money been sent, or is a payment waiting?",
          "why": "Everything else can wait. The chance to get a transfer back falls with every hour.",
          "how": [
            "Call the finance team. Ask for payments to the new account, and for changes of bank details since the first message.",
            "Ask about all kinds: transfers, direct debits, salaries, gift cards, and crypto payments.",
            "Look for scheduled payments, not only finished ones."
          ],
          "traps": [
            "The person who paid may be afraid to say so. Ask kindly, and ask the bank records too.",
            "Several small payments can hide one large loss."
          ],
          "vendor": [
            "Canada: the RCMP says to tell your financial institution at once, with the amount and the account it went to, to ask for a recall, and to ask it to contact the receiving bank. Report it to the local police as BEC or wire fraud, to the Canadian Anti-Fraud Centre (reportcyberandfraud.canada.ca or 1-888-495-8501), and to the Canadian Centre for Cyber Security (contact@cyber.gc.ca)."
          ],
          "coverage": "The finance team checked payments and changes of bank details since the first message, not only the one in the report",
          "answers": [
            { "id": "sent", "label": "Yes, money was sent", "go": "recall", "finding": "Money was sent to an account that the attacker may control.", "urgent": ["active"] },
            { "id": "waiting", "label": "A payment is prepared, scheduled, or approved", "go": "hold", "finding": "A payment to an account that the attacker may control was prepared but not sent.", "urgent": ["active"] },
            { "id": "none", "label": "No payment was made or prepared", "go": "stakes", "finding": "The finance team found no payment and no changed bank details.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "hold", "gap": "Whether money was sent could not be checked yet. Ask the finance team to stop payments to this recipient until it is known." }
          ]
        },
        "recall": {
          "level": 1,
          "title": "Call the bank",
          "ask": "Has the bank been asked to call the money back?",
          "why": "This is the one step in this playbook where minutes count. Banks can sometimes stop or return a transfer while it is on its way.",
          "how": [
            "Have the finance team call your own bank now, on its known fraud number. Ask for a recall, and for contact with the bank that received the money.",
            "Report the crime to the police or the national reporting office at the same time. They may be able to help freeze the money.",
            "Have ready: amount, currency, date, reference, and both accounts.",
            "Write down who called whom, when, and the case number."
          ],
          "traps": [
            "Do not wait until the investigation is finished. The bank needs the report, not the proof.",
            "A phone number from the fraudulent invoice leads to the attacker.",
            "People who offer to get lost money back for a fee are often the next fraud."
          ],
          "vendor": [
            "United States: the FBI asks victims to contact their bank at once and to file a complaint at ic3.gov, whatever the amount. Its Recovery Asset Team works with banks to freeze transfers. Other countries have their own reporting office."
          ],
          "answers": [
            { "id": "done", "label": "Yes, the bank and the police were told", "go": "stakes", "finding": "The bank was asked to recall the money, and the crime was reported." },
            { "id": "bank", "label": "Only the bank so far", "go": "stakes", "finding": "The bank was asked to recall the money. The crime was not reported yet." },
            { "id": "no", "label": "No, not yet", "go": "stakes", "finding": "The bank was not asked to recall the money yet. This has to happen now.", "urgent": ["active"] },
            { "id": "unknown", "label": "Can't tell", "go": "stakes", "gap": "Whether the bank was told is unknown. Call the finance team now." }
          ]
        },
        "hold": {
          "level": 1,
          "title": "Stop the payment",
          "ask": "Is the payment stopped?",
          "why": "A payment that did not leave is the best result you can get here.",
          "how": [
            "Ask the finance team to stop the payment in the system, not only to \"keep an eye on it\".",
            "Ask them to block the new bank details for this supplier or employee.",
            "Get a confirmation with the name and the time."
          ],
          "traps": [
            "An automatic payment run at night does not know about your call.",
            "A second person may approve the same payment, because the request went to them too."
          ],
          "answers": [
            { "id": "stopped", "label": "Yes, confirmed by the finance team", "go": "stakes", "finding": "The finance team confirmed that the payment and the new bank details are blocked." },
            { "id": "sent", "label": "Too late, it was sent", "go": "recall", "finding": "The payment was sent before it could be stopped.", "urgent": ["active"] },
            { "id": "open", "label": "Not yet", "go": "stakes", "finding": "The payment is not stopped yet. This has to happen now.", "urgent": ["active"] },
            { "id": "unknown", "label": "Can't tell", "go": "stakes", "gap": "Whether the payment is stopped is unknown." }
          ]
        },
        "stakes": {
          "level": 1,
          "sameAs": "generic.alert/stakes",
          "title": "What is at stake",
          "ask": "Does it involve something that cannot wait?",
          "why": "A stolen mailbox of a director, or a list with everyone's tax data, is more than a payment.",
          "how": [
            "Check whose name or mailbox was used, and what that person can approve.",
            "Check whether the request was about data: salary lists, tax forms, or customer records.",
            "If more than one answer applies, pick the most serious one and tick the others under Urgent."
          ],
          "traps": [
            "Finance and HR staff often have no administrator role, and still have access that counts as critical."
          ],
          "answers": [
            { "id": "ransomware", "label": "Ransomware signs", "go": "message", "finding": "Signs of ransomware are present.", "urgent": ["ransomware"] },
            { "id": "privileged", "label": "A privileged account or a critical system", "go": "message", "finding": "A privileged account or a critical system is involved.", "urgent": ["privileged"] },
            { "id": "sensitive", "label": "Sensitive data was accessed", "go": "message", "finding": "Sensitive data was accessed.", "urgent": ["sensitive"] },
            { "id": "none", "label": "I checked, and none of these", "go": "message", "finding": "No privileged account, critical system, ransomware sign, or sensitive data is involved." },
            { "id": "unknown", "label": "Can't tell", "go": "message", "gap": "The importance of the accounts and data is unknown. Ask the finance or HR lead." }
          ]
        },
        "message": {
          "level": 1,
          "title": "The whole conversation",
          "ask": "Do you have the whole conversation, with the original headers?",
          "why": "The attacker often joins a real conversation. The place where the sender changes is the most important line of the case.",
          "how": [
            "Export every message of the conversation from the mail system, with full headers.",
            "Go through it in time order. Compare the sender address, the Reply-To address, and the tone of each message.",
            "Mark the last message that is certainly real, and the first that is false."
          ],
          "traps": [
            "The quoted text below a message can be changed or invented. Compare it with the real earlier messages.",
            "The people in copy can be false too, with addresses that look like your colleagues."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["email", "domain"], "lookFor": "Every message between these people since the first contact." }
          ],
          "answers": [
            { "id": "whole", "label": "Yes, the whole conversation with headers", "go": "origin", "finding": "The whole conversation was obtained with full headers." },
            { "id": "part", "label": "Only a part, a screenshot, or a call", "go": "origin", "finding": "Only a part of the conversation was available, so where it changed may be missed." },
            { "id": "unknown", "label": "Can't tell", "go": "origin", "gap": "The conversation was not available." }
          ]
        },
        "origin": {
          "level": 1,
          "title": "Where it came from",
          "ask": "Where was the request really sent from?",
          "why": "This decides whose mailbox has to be cleaned: nobody's, your partner's, or yours.",
          "how": [
            "Compare the domain letter by letter with the real one. Look up its age.",
            "If the domain is the real one, read the SPF, DKIM, and DMARC results in the header that your mail system added.",
            "For an internal sender, check your own logs: was the message sent from the real mailbox, and from which address?"
          ],
          "traps": [
            "Passing checks on a partner's real domain can mean that the partner's mailbox is stolen.",
            "A phone shows only the name of the sender. The victim may never have seen the address."
          ],
          "tools": [
            { "app": "totalosint", "label": "Look up the sender", "use": ["domain", "email", "ip"], "lookFor": "The age of the domain, and how close it is to the real one." },
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["email"], "lookFor": "Whether the message left one of your own mailboxes." }
          ],
          "vendor": [
            "ATT&CK: T1657 Financial Theft, T1586.002 Compromise Accounts: Email Accounts, T1583.001 Acquire Infrastructure: Domains."
          ],
          "answers": [
            { "id": "lookalike", "label": "Outside: a forged name, or a look-alike domain", "go": "statement", "finding": "The request came from outside, with a forged name or a look-alike domain." },
            { "id": "partner", "label": "The real mailbox of a partner", "go": "statement", "finding": "The request came from the real mailbox of a partner, which may be stolen." },
            { "id": "ours", "label": "One of our own mailboxes", "go": "statement", "finding": "The request came from one of our own mailboxes.", "urgent": ["active"] },
            { "id": "real", "label": "The real sender, and nothing looks changed", "go": "statement", "finding": "The request came from the real sender, and nothing in the message looks changed." },
            { "id": "unknown", "label": "Can't tell", "go": "statement", "gap": "Where the request came from could not be checked." }
          ]
        },
        "statement": {
          "level": 1,
          "sameAs": "generic.alert/statement",
          "title": "Testable statement",
          "record": false,
          "ask": "Can you state what happened in a way that can be tested?",
          "why": "Finance, legal, and the bank will all ask for the same sentence. Write it once, with facts only.",
          "how": [
            "Write: this sender asked this person at this time to do this, from this address.",
            "If malicious, expect some of these: a new domain, changed bank details, pressure or secrecy, an unknown sign-in to a mailbox, a rule that hides replies.",
            "If harmless, expect: the partner confirms by phone, the new account belongs to them, and the change follows the normal process."
          ],
          "traps": [
            "Pressure and secrecy are typical, but a calm and friendly request can be false too."
          ],
          "fields": ["statement", "ifMalicious", "ifBenign"],
          "answers": [
            { "id": "written", "label": "Yes, it is written down", "go": "history", "finding": "A testable statement was written, with the evidence expected for each explanation." },
            { "id": "unknown", "label": "Can't tell", "go": "history", "gap": "The evidence did not allow a testable statement yet. Come back to it after the next checks." }
          ]
        },
        "history": {
          "level": 1,
          "sameAs": "generic.alert/history",
          "title": "Seen before?",
          "ask": "Has this fired before for the same sender, recipient, or partner?",
          "why": "The attacker may have tried another person first. A phishing case last month may be how it started.",
          "how": [
            "Search the SIEM and SOAR for earlier alerts on the sender, the domain, and both mailboxes, phishing and sign-in alerts too.",
            "Search tickets for the partner's name, and for earlier changes of bank details.",
            "Ask the finance team about strange requests in the last months."
          ],
          "traps": [
            "A refused request that nobody reported is the most useful one. Ask for it."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["email", "domain"], "lookFor": "Other recipients of the same sender or domain." }
          ],
          "coverage": "The search covered the SIEM or SOAR and the ticket system, for at least the last 30 days",
          "answers": [
            { "id": "same", "label": "Yes, and the old conclusion was well founded and fits this case", "go": "verify", "finding": "The same sender or request was seen before. The earlier conclusion was based on evidence and fits this case." },
            { "id": "doubtful", "label": "Yes, but the old conclusion is weak or does not fit", "go": "verify", "finding": "The same sender or request was seen before, but the earlier conclusion is not well supported or does not fit this case." },
            { "id": "none", "label": "Nothing found", "go": "verify", "finding": "No earlier alert or case was found for this sender, recipient, or partner.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "verify", "gap": "Past alerts and tickets could not be searched." }
          ]
        },
        "verify": {
          "level": 1,
          "title": "Ask the real sender",
          "ask": "Did the real sender confirm exactly this request?",
          "why": "One call to a known number decides most of these cases.",
          "how": [
            "Take the number from your own records: the contract, the supplier file, or the company directory.",
            "Ask openly: did you send us something about bank details? Let them say which account.",
            "For a colleague, go there, or call them on a known number."
          ],
          "traps": [
            "Numbers in the message, in its signature, or on the new invoice can belong to the attacker.",
            "A voice can be imitated. Call back yourself, do not accept a call as proof.",
            "\"Yes, we changed our bank\" is not enough. Compare the account number."
          ],
          "answers": [
            { "id": "confirmed", "label": "Yes, confirmed through a number that we already had", "go": "outcome:benign", "finding": "The real sender confirmed the exact request and account through a number that was already on file." },
            { "id": "denied", "label": "No, they did not send it", "go": "recipients", "finding": "The real sender denies the request." },
            { "id": "claimed", "label": "Someone says it is fine, but not through a safe channel", "go": "recipients", "finding": "The request was called genuine, but not through a safe channel.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "recipients", "gap": "The real sender could not be reached through a safe channel. Payments stay stopped until then." }
          ]
        },
        "recipients": {
          "level": 2,
          "title": "Who else was asked?",
          "ask": "Did others get the same or a similar request?",
          "why": "If one clerk refuses, the attacker writes to the next one.",
          "how": [
            "Search for the sender, the domain, the Reply-To address, and the bank details in all mailboxes.",
            "Search for other look-alikes of your own domain and of this partner's domain.",
            "Ask the finance, HR, and assistant teams about calls and chat messages too."
          ],
          "traps": [
            "The attacker may use another name and domain for each person. Search for the text and the account number."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.recipients", "label": "Who else got this message", "use": ["email", "domain"], "lookFor": "Other recipients of the same sender or domain." },
            { "app": "totalhunt", "recipe": "search.any.keyword", "label": "Where a value appears, across every table", "use": ["email", "domain"], "lookFor": "The Reply-To address or domain in other logs." }
          ],
          "coverage": "The search covered all mailboxes, and the finance and HR teams were asked",
          "answers": [
            { "id": "more", "label": "Yes, others were asked", "go": "given", "finding": "Other people got the same or a similar request." },
            { "id": "one", "label": "No, only this person", "go": "given", "finding": "No other recipient of a similar request was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "given", "gap": "Whether others were asked could not be checked." }
          ]
        },
        "given": {
          "level": 2,
          "title": "What was given away?",
          "ask": "What did the victim give or change besides money?",
          "why": "Data and changed bank details cause the next loss, long after the first payment.",
          "how": [
            "Read all replies of the victim. Note every document, number, and name that was sent.",
            "Check the records in finance and HR systems: bank details of suppliers and employees, contact data, approvers.",
            "Ask whether they opened a link or typed a password on the way."
          ],
          "traps": [
            "A sent list of open invoices tells the attacker whom to write to next.",
            "A salary redirect is often noticed only on payday."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["email", "user"], "lookFor": "All replies to the attacker, with attachments." }
          ],
          "coverage": "All replies of the victim were read, and the finance and HR records were compared with the time before the request",
          "answers": [
            { "id": "data", "label": "Personal, salary, tax, or customer data", "go": "mailbox", "finding": "Personal, salary, tax, or customer data was sent to the attacker. Legal or privacy must be told.", "urgent": ["sensitive"] },
            { "id": "records", "label": "Bank or contact details were changed in our systems", "go": "mailbox", "finding": "Bank or contact details in our systems were changed because of the request." },
            { "id": "password", "label": "A password, a code, or remote access", "go": "mailbox", "finding": "The victim gave away a password, a code, or remote access.", "urgent": ["active"] },
            { "id": "nothing", "label": "Nothing beyond normal conversation", "go": "mailbox", "finding": "No data, changed record, or password was found to have been given away.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "mailbox", "gap": "What the victim gave away could not be checked." }
          ]
        },
        "mailbox": {
          "level": 2,
          "title": "Is one of ours stolen?",
          "ask": "Are there signs that someone else controls one of our mailboxes?",
          "why": "If the attacker knew amounts, dates, and names, somebody read real mail. The question is whose.",
          "how": [
            "Check the mailboxes of everyone in the conversation, not only the sender.",
            "Look for inbox rules, forwarding, delegates, and new app consents.",
            "Look for sign-ins from new places in the weeks before the first false message.",
            "If your side is clean, tell the partner that the leak may be on theirs."
          ],
          "traps": [
            "Rules with odd names, or ones that move mail to RSS Feeds or Archive, hide the replies.",
            "Forwarding that was set up months ago still works after a password change.",
            "A clean mailbox today can have been cleaned by the attacker."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.mailbox.rules", "label": "Inbox rules and forwarding", "use": ["user"], "lookFor": "Rules that hide, move, or forward mail about payments." },
            { "app": "totalhunt", "recipe": "identity.signin.overview", "label": "A user's sign-ins", "use": ["user"], "lookFor": "Sign-ins from new places before the first false message." },
            { "app": "totalhunt", "recipe": "identity.app.consent", "label": "App consents and new app credentials", "use": ["user"], "lookFor": "An app with access to mail." }
          ],
          "vendor": [
            "ATT&CK: T1114.003 Email Forwarding Rule, T1564.008 Email Hiding Rules, T1534 Internal Spearphishing."
          ],
          "coverage": "Rules, forwarding, and sign-ins were checked for all of our mailboxes in the conversation, since before the first false message",
          "answers": [
            { "id": "yes", "label": "Yes, there are signs", "go": "verdict", "finding": "There are signs that someone else controls one of our mailboxes.", "urgent": ["active"] },
            { "id": "none", "label": "No signs found on our side", "go": "verdict", "finding": "No sign of a stolen mailbox was found on our side.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "verdict", "gap": "Whether one of our mailboxes is stolen could not be checked." }
          ]
        },
        "verdict": {
          "level": 2,
          "title": "What the evidence supports",
          "record": false,
          "ask": "Read your statement again. What does the evidence support?",
          "why": "The bank, legal, and the partner act on this answer. Keep what you know apart from what you suspect.",
          "how": [
            "Compare the evidence with both lists: what you expected if malicious, and if harmless.",
            "Look at the gaps. Is the only support for \"harmless\" a message from the suspicious address?",
            "If it is fraud, continue with level 3, also if no money was lost."
          ],
          "traps": [
            "No loss is not the same as no fraud. The next try will be better.",
            "A dispute with a real supplier can look like fraud. Then it belongs to legal, not to you."
          ],
          "answers": [
            { "id": "malicious", "label": "Fraud, or an attempt at it", "go": "leak", "finding": "The evidence supports fraud or an attempt at it." },
            { "id": "benign", "label": "A real request, unusual but confirmed", "go": "outcome:benign", "finding": "The evidence supports a real request that was unusual but confirmed." },
            { "id": "false", "label": "The rule matched a normal message", "go": "outcome:false-positive", "finding": "The evidence shows that the rule matched a normal message." },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:inconclusive", "gap": "The evidence does not separate the possible explanations." }
          ]
        },
        "leak": {
          "level": 3,
          "title": "How they knew",
          "ask": "How did the attacker know enough to write this?",
          "why": "A request with real invoice numbers comes from somebody's mailbox. A generic one needs only your website.",
          "how": [
            "List every detail in the false messages: names, amounts, invoice numbers, dates, style.",
            "For each one, ask who had it before that day.",
            "Compare the time of the first false message with the sign-ins and rules on your side, and with what the partner found."
          ],
          "traps": [
            "Both sides like to blame the other. Write down evidence, not a suspicion. Money may depend on it."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.mailbox.access", "label": "Mailbox items accessed or sent", "use": ["user"], "lookFor": "Reads of the real conversation from an unknown address." },
            { "app": "totalhunt", "recipe": "identity.session.activity", "label": "Everything done in one session", "use": ["user"], "lookFor": "Searches for words such as invoice or payment." }
          ],
          "vendor": [
            "Microsoft 365: MailItemsAccessed records tell single opened messages (Bind) from whole synchronized folders (Sync). After a sync by the attacker, count every message in the folder as read."
          ],
          "answers": [
            { "id": "ours", "label": "From one of our mailboxes or systems", "go": "told", "finding": "Evidence shows that the attacker read one of our mailboxes or systems.", "urgent": ["active"] },
            { "id": "partner", "label": "From the partner", "go": "told", "finding": "Evidence shows that the knowledge came from the side of the partner." },
            { "id": "public", "label": "From public or guessed information", "go": "told", "finding": "The false messages hold only public or guessed information." },
            { "id": "likely", "label": "There is a likely source, but no evidence", "go": "told", "finding": "There is a likely source, but no direct evidence.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "told", "gap": "How the attacker knew the details is unknown, so somebody may still be reading." }
          ]
        },
        "told": {
          "level": 3,
          "title": "Who must know",
          "ask": "Do all affected people and organizations know?",
          "why": "The partner may be losing money to the same attacker right now. Legal duties can start when you learn of it.",
          "how": [
            "Tell the partner by phone. Give them the false domain, the account, and the times.",
            "Tell legal, and the insurer if you have cover for fraud. Policies can have short deadlines.",
            "If personal data was sent, tell privacy which data and how many people.",
            "Warn the finance and HR teams with the exact example."
          ],
          "traps": [
            "Do not write to a partner's mailbox that may be stolen. The attacker reads it too."
          ],
          "vendor": [
            "Canada: under the federal private-sector law (PIPEDA), a breach that creates a real risk of significant harm must be reported to the Privacy Commissioner, and the affected people told, as soon as feasible. A record is kept of every breach. Quebec has its own law, with prompt notice to the Commission d'accès à l'information and a register. Other rules can apply to public bodies, health data, and some provinces. Legal or privacy decides."
          ],
          "answers": [
            { "id": "all", "label": "Yes, everyone on the list was told", "go": "after", "finding": "The partner, legal, and the affected teams were told." },
            { "id": "some", "label": "Some were told", "go": "after", "finding": "Only some of the affected people and organizations were told so far." },
            { "id": "unknown", "label": "Can't tell", "go": "after", "gap": "Who was told is unknown." }
          ]
        },
        "after": {
          "level": 3,
          "title": "Quiet after containment?",
          "ask": "Has the attacker tried again?",
          "why": "They know your people and your process now. Expect a second try.",
          "how": [
            "Finish the containment steps under Urgent first, and write down when each was done.",
            "Then search for new messages from related domains, and new requests to finance and HR.",
            "Ask the finance team to check the next payment run by hand.",
            "Search again after a week."
          ],
          "traps": [
            "The second try can come from another domain, by phone, or in the name of the bank."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "email.message.trace", "label": "Messages by sender, recipient, or subject", "use": ["domain", "email"], "lookFor": "New messages from related domains." }
          ],
          "coverage": "All containment steps are done, and mail and payments were checked for at least a day since then",
          "answers": [
            { "id": "new", "label": "Yes, there is a new try or new activity", "go": "follow", "finding": "The attacker tried again after containment.", "urgent": ["active"] },
            { "id": "quiet", "label": "No new activity found", "go": "follow", "finding": "No new try by the attacker was found after containment.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "follow", "gap": "Containment is not finished, or there was no check after it." }
          ]
        },
        "follow": {
          "level": 3,
          "title": "What comes next",
          "ask": "Which follow-up needs its own investigation?",
          "why": "The money is handled. A stolen mailbox stays open until somebody works through the sign-in.",
          "how": [
            "If one of your mailboxes shows signs, investigate the sign-in. It has the steps to remove the attacker completely.",
            "If it started with a harmful link or file, look at that message too, because others may have received it.",
            "If several apply, take the mailbox first."
          ],
          "traps": [
            "Deleting the inbox rule removes a symptom. The attacker still has the session."
          ],
          "answers": [
            { "id": "account", "label": "One of our accounts may be stolen", "go": "playbook:identity.suspicious-signin", "else": "outcome:malicious", "finding": "One of our accounts may be stolen and needs its own investigation.", "urgent": ["active"] },
            { "id": "message", "label": "A harmful link or file that others may have received", "go": "playbook:email.phishing", "else": "outcome:malicious", "finding": "A harmful link or file was part of it and needs its own investigation." },
            { "id": "nothing", "label": "None, or it was already investigated in this case", "go": "outcome:malicious", "finding": "No account or message is left to investigate." },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:malicious", "gap": "Whether one of our accounts is stolen is unknown. Revoke the sessions and reset the passwords of the people in the conversation." }
          ]
        }
      },
      "containment": {
        "preserve": [
          { "id": "save-thread", "text": "Export the whole conversation with full headers, from every mailbox that was part of it." },
          { "id": "save-rules", "text": "Export the inbox rules, forwarding, and sign-in logs of these mailboxes before anyone changes them." },
          { "id": "save-payment", "text": "Keep the payment records, the false invoice, and the notes of all calls." }
        ],
        "contain": [
          { "id": "call-bank", "text": "Money was sent: have the finance team call your bank now, and ask for a recall. Report it to the police." },
          { "id": "stop-payments", "text": "Stop all payments to the new account, and set the bank details back to the ones that were confirmed." },
          { "id": "safe-phone", "text": "Talk by phone or in person, also with the partner.", "note": "The attacker may read the mail on either side." },
          { "id": "lock-mailbox", "text": "A mailbox of yours shows signs: disable the account or revoke its sessions, reset the password, and check MFA methods, app consents, rules, and forwarding.", "note": "One of these alone can leave the attacker in." },
          { "id": "block-domain", "text": "Block the false domain and address, for mail in both directions." }
        ]
      },
      "outcomes": {
        "malicious": {
          "needs": ["trigger", "ongoing", "payment", "stakes", "message", "origin", "verify", "recipients", "given", "mailbox", "leak", "told", "after", "follow"],
          "actions": [
            { "id": "callback-rule", "text": "Ask the finance team for a fixed rule: every change of bank details is confirmed by a call to a known number." },
            { "id": "two-people", "text": "Ask for a second approval for new accounts and large payments." },
            { "id": "report-domain", "text": "Report the look-alike domain to its registrar." },
            { "id": "support-victim", "text": "Support the person who was deceived.", "note": "Blame teaches others to stay silent." }
          ]
        },
        "benign": {
          "needs": ["trigger", "payment", "origin", "verify"],
          "actions": [
            { "id": "release-payment", "text": "Tell the finance team who confirmed the request, and when, so that they can release the payment." },
            { "id": "note-change", "text": "Ask the owner of the supplier record to note the change, and how it was confirmed." }
          ]
        },
        "false-positive": {
          "needs": ["trigger", "payment", "origin"],
          "actions": [
            { "id": "tune-words", "text": "Send the owner of the rule this message, and the exact word or name that matched wrongly." },
            { "id": "test-words", "text": "Ask for a test that the changed rule still catches a look-alike sender." }
          ]
        },
        "inconclusive": {
          "needs": ["trigger", "ongoing", "payment", "stakes", "message", "origin", "history", "verify", "recipients", "given", "mailbox"],
          "actions": [
            { "id": "keep-stopped", "text": "Keep the payment stopped until the real sender confirms it by phone." },
            { "id": "get-thread", "text": "Request the missing messages, also from the partner." },
            { "id": "watch-domain", "text": "Set up monitoring for the sender, the domain, and the mailboxes, with a date for the next look." }
          ]
        }
      }
    }
  ]
});
