// The playbook for a suspicious process or command. Strict JSON between the parentheses, checked by cleanPlaybook in
// js/validation.js. The comments in playbook-generic-alert.js and playbook-identity-suspicious-signin.js explain the fields.
totaltriageData('playbook-endpoint-suspicious-process', {
  "schemaVersion": 1,
  "playbooks": [
    {
      "id": "endpoint.suspicious-process",
      "title": "Suspicious process or command",
      "about": "An unusual command line, script, parent process, or remote access tool on a computer or server.",
      "version": 3,
      "reviewed": "2026-12-31",
      "match": {
        "words": [
          "process", "suspicious process", "command line", "commandline", "PowerShell", "encoded command", "script", "suspicious script",
          "cmd.exe", "rundll32", "regsvr32", "mshta", "wscript", "cscript", "certutil", "bitsadmin", "wmic", "WMI", "PsExec",
          "living off the land", "LOLBin", "LOLBAS", "LSASS", "credential dumping", "mimikatz", "process injection", "parent process",
          "child process", "scheduled task", "remote access tool", "remote access software", "RMM", "AnyDesk", "TeamViewer", "ScreenConnect",
          "lateral movement", "reverse shell"
        ],
        "entities": ["host", "process", "user"]
      },
      "sources": [
        "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688",
        "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows",
        "https://learn.microsoft.com/en-us/defender-endpoint/respond-machine-alerts",
        "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a",
        "https://attack.mitre.org/techniques/T1059/001/",
        "https://attack.mitre.org/techniques/T1027/",
        "https://attack.mitre.org/techniques/T1218/",
        "https://attack.mitre.org/techniques/T1036/003/",
        "https://attack.mitre.org/techniques/T1134/004/",
        "https://attack.mitre.org/techniques/T1003/001/",
        "https://attack.mitre.org/techniques/T1105/",
        "https://attack.mitre.org/techniques/T1219/",
        "https://attack.mitre.org/techniques/T1204/004/",
        "https://attack.mitre.org/techniques/T1047/",
        "https://attack.mitre.org/techniques/T1021/001/",
        "https://attack.mitre.org/techniques/T1021/002/",
        "https://attack.mitre.org/techniques/T1053/005/",
        "https://attack.mitre.org/techniques/T1543/003/",
        "https://attack.mitre.org/techniques/T1547/001/",
        "https://attack.mitre.org/techniques/T1685/",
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
          "why": "Rules for processes match a name, a parent, or a piece of a command line. Until you know which one, you cannot tell whether it matters.",
          "how": [
            "Open the rule. Did it match the program, its parent, a word in the command line, or a rare combination?",
            "Copy the full command line, the path, the parent, the user, and the time in UTC from the raw event.",
            "Read the whole command, not only the part that the alert shows. Alerts shorten long ones.",
            "Add the host, the user, and the process under Entities."
          ],
          "traps": [
            "The title names a technique, such as \"credential dumping\". The rule may have matched only one word.",
            "The same word can sit in a file name, a comment, or a search query."
          ],
          "fields": ["alertTitle", "alertSource", "alertTime", "behavior", "logic", "rawEvent", "entities"],
          "vendor": [
            "Windows event 4688 has an empty command line by default. A policy has to turn it on. PowerShell records the script text in event 4104 when script block logging is on."
          ],
          "answers": [
            { "id": "known", "label": "I can say which event and which condition matched", "go": "ongoing", "finding": "The process event and the condition that matched are identified." },
            { "id": "partly", "label": "I have the event, but the rule logic is hidden", "go": "ongoing", "finding": "The process event is identified. The rule logic is not visible, so why it matched is inferred.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "ongoing", "gap": "What made the rule fire is unknown. Ask the owner of the rule for its logic and the raw event." }
          ]
        },
        "ongoing": {
          "level": 1,
          "sameAs": "generic.alert/ongoing",
          "title": "Still happening?",
          "ask": "Is it still happening, or has it been stopped?",
          "why": "A single command is over in a second. A person at the keyboard types the next one while you read.",
          "how": [
            "Check whether the process, or a child of it, is still running or connected.",
            "Look for newer commands by the same user on the same host.",
            "Read what the endpoint product did: blocked it, ended it, or only reported it."
          ],
          "traps": [
            "Ending one process does not end the others that it started.",
            "Several different commands within minutes, with pauses and typing mistakes, point to a person."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.timeline.host", "label": "Everything on one host around a time", "use": ["host", "user"], "lookFor": "Commands and connections after the alert time." }
          ],
          "answers": [
            { "id": "active", "label": "Yes, it is happening now", "go": "stakes", "finding": "The process, or activity that followed from it, was still in progress at the time of the check.", "urgent": ["active"] },
            { "id": "blocked", "label": "It was blocked before it took effect", "go": "stakes", "finding": "The endpoint product blocked the process before it took effect." },
            { "id": "stopped", "label": "It happened and has stopped, or was remediated", "go": "stakes", "finding": "The process ran, and the activity has stopped or was remediated." },
            { "id": "unknown", "label": "Can't tell", "go": "stakes", "gap": "Whether the activity is still in progress is unknown. Treat it as in progress until a source shows otherwise." }
          ]
        },
        "stakes": {
          "level": 1,
          "sameAs": "generic.alert/stakes",
          "title": "What is at stake",
          "ask": "Does it involve something that cannot wait?",
          "why": "What a process can do depends on the account it runs as, and on the host it runs on.",
          "how": [
            "Look at the account: a normal user, a local administrator, SYSTEM, a service account, or a domain administrator?",
            "Look up what the host does. A domain controller, identity server, backup server, or hypervisor counts as critical.",
            "Ransomware signs: shadow copies or backups deleted, recovery switched off, security tools stopped, many files changed.",
            "If more than one answer applies, pick the most serious one and tick the others under Urgent."
          ],
          "traps": [
            "SYSTEM on a workstation is common for software installation. The same on a domain controller needs a reason."
          ],
          "answers": [
            { "id": "ransomware", "label": "Ransomware signs", "go": "playbook:endpoint.ransomware", "else": "chain", "finding": "Signs of ransomware are present.", "urgent": ["ransomware"] },
            { "id": "privileged", "label": "A privileged account or a critical system", "go": "chain", "finding": "A privileged account or a critical system is involved.", "urgent": ["privileged"] },
            { "id": "sensitive", "label": "Sensitive data was accessed", "go": "chain", "finding": "Sensitive data was accessed.", "urgent": ["sensitive"] },
            { "id": "none", "label": "I checked, and none of these", "go": "chain", "finding": "No privileged account, critical system, ransomware sign, or sensitive data is involved." },
            { "id": "unknown", "label": "Can't tell", "go": "chain", "gap": "The importance of the account or host is unknown. Ask the asset or identity owner." }
          ]
        },
        "chain": {
          "level": 1,
          "title": "What started it",
          "ask": "What started the process, and does that make sense?",
          "why": "The parent often tells more than the process. PowerShell started by a management agent is routine. PowerShell started by a document is not.",
          "how": [
            "Follow the chain up to its origin: a person, a service, a scheduled task, a document, a browser, or another host.",
            "Check that each step fits: the right parent, account, path, and time.",
            "For a service or a task, find out who created it, and when."
          ],
          "traps": [
            "The parent can be forged. If the chain does not fit the other events, do not trust it.",
            "The parent may have ended, and its number may have been used again. Compare the start times.",
            "A command that a user pasted has Explorer or a terminal as its parent, just like normal work."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.process.tree", "label": "A process, its parents, and its children", "use": ["host", "process"], "lookFor": "The whole chain above and below the process." },
            { "app": "totalhunt", "recipe": "endpoint.logon.activity", "label": "Local, remote, and RDP logons on a host", "use": ["host", "user"], "lookFor": "A remote logon just before the start." }
          ],
          "vendor": [
            "ATT&CK: T1134.004, Parent PID Spoofing.",
            "Typical remote starts on Windows: services.exe for PsExec and similar tools, WmiPrvSE.exe for WMI, and wsmprovhost.exe for PowerShell remoting."
          ],
          "answers": [
            { "id": "expected", "label": "A management tool, a service, or a user, as expected", "go": "command", "finding": "The process was started in an expected way, by a known tool, service, or user." },
            { "id": "content", "label": "A document, a mail program, a browser, or a script from the user", "go": "command", "finding": "The process was started by a document, a mail program, a browser, or a script of the user." },
            { "id": "server", "label": "A web server, database, or other service that should not start it", "go": "command", "finding": "A service that should not start such a process started it, which can mean that the service was attacked.", "urgent": ["active"] },
            { "id": "remote", "label": "Another host, through a remote connection", "go": "command", "finding": "The process was started from another host." },
            { "id": "unknown", "label": "Can't tell", "go": "command", "gap": "What started the process could not be found out." }
          ]
        },
        "command": {
          "level": 1,
          "title": "What the command does",
          "ask": "What does the command do, in plain words?",
          "why": "If you cannot explain the command, you cannot judge it. Most of the evidence is in that one line.",
          "how": [
            "Take it apart: the program, each option, each address, each file.",
            "Decode encoded parts in a tool that does not run them. Repeat until you can read the result.",
            "For a script, get the content of the script. The command line shows only its name.",
            "If you use an AI tool to explain it, check each claim against the documentation. Take out passwords and names first."
          ],
          "traps": [
            "Encoding alone does not make it bad. Management tools encode commands too.",
            "A short and simple command can be the harmful one, such as adding a user or an exclusion.",
            "Never run the command to see what it does."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.process.commandline", "label": "Command lines that match a pattern", "use": ["host", "process"], "lookFor": "The full command line, and similar ones close to it." },
            { "app": "totalosint", "label": "Look up indicators", "use": ["domain", "ip", "hash"], "lookFor": "Addresses and files that the command names." }
          ],
          "vendor": [
            "ATT&CK: T1059.001 PowerShell, T1027 Obfuscated Files or Information, T1003.001 LSASS Memory, T1105 Ingress Tool Transfer."
          ],
          "answers": [
            { "id": "harmful", "label": "It hides, downloads and runs code, steals passwords, or switches off protection", "go": "program", "finding": "The command does something that fits an attack: it hides, loads and runs code, takes passwords, or weakens protection." },
            { "id": "explore", "label": "It looks around: users, groups, hosts, shares", "go": "program", "finding": "The command collects information about users, groups, hosts, or shares. Administrators and attackers both do this." },
            { "id": "admin", "label": "It is a normal administration or software task", "go": "program", "finding": "The command performs a normal administration or software task." },
            { "id": "unknown", "label": "Can't tell", "go": "program", "gap": "What the command does could not be found out, for example because the script or the command line is missing." }
          ]
        },
        "program": {
          "level": 1,
          "title": "Is the program genuine?",
          "ask": "Is the program what its name says?",
          "why": "The name is chosen by whoever saved the file. A system tool in the wrong folder, or with another name, is a strong sign.",
          "how": [
            "Compare the path, the signature, the original file name in the file, and the hash with the real program.",
            "If it is a system tool, ask whether it loads something else: a library, a script, or a web address.",
            "If it is a remote access tool, find out which account or server it connects to, and who installed it."
          ],
          "traps": [
            "A real, signed system tool can run harmful code for the attacker. \"Signed by Microsoft\" clears the tool, not the command.",
            "Remote access tools that need no installation leave no entry in the list of installed programs."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.file.by-hash", "label": "Where a file hash has been seen", "use": ["hash"], "lookFor": "How common this file is, and under which names." },
            { "app": "totalosint", "label": "Look up indicators", "use": ["hash"], "lookFor": "The real name and publisher of the file." }
          ],
          "vendor": [
            "ATT&CK: T1218 System Binary Proxy Execution, T1036.003 Rename Legitimate Utilities, T1219 Remote Access Tools."
          ],
          "answers": [
            { "id": "system", "label": "A real system tool, in its normal place", "go": "statement", "finding": "The program is a genuine system tool in its normal place. This does not clear what it was used for." },
            { "id": "product", "label": "A known product or admin tool, with a valid signature", "go": "statement", "finding": "The program is a known product with a valid signature." },
            { "id": "disguised", "label": "A renamed tool, or one in the wrong place", "go": "statement", "finding": "The program is renamed or runs from an unusual place, which fits an attempt to hide it." },
            { "id": "file", "label": "An unknown or malicious file", "go": "playbook:endpoint.malware", "else": "statement", "finding": "The program is an unknown or malicious file." },
            { "id": "unknown", "label": "Can't tell", "go": "statement", "gap": "Whether the program is genuine could not be checked." }
          ]
        },
        "statement": {
          "level": 1,
          "sameAs": "generic.alert/statement",
          "title": "Testable statement",
          "record": false,
          "ask": "Can you state what happened in a way that can be tested?",
          "why": "You can now say who ran what, from where, and to do what. Write it down before you look for more.",
          "how": [
            "Write: this account ran this command through this parent on this host at this time, and the rule matched because of this.",
            "If malicious, expect some of these: a sign-in from an unusual host, more commands that look around, a new address, a new task or service.",
            "If harmless, expect: a change ticket or a schedule, the same command on similar hosts, and the usual account of an administrator."
          ],
          "traps": [
            "\"Suspicious PowerShell\" cannot be tested. \"This account downloaded this script from this address\" can."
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
          "ask": "Has this fired before for the same host, user, or command?",
          "why": "A script that alerts every Monday has an owner. Find the ticket that names them.",
          "how": [
            "Search the SIEM and SOAR for earlier alerts on the host, the account, and a piece of the command that does not change.",
            "Search tickets and change records for the host, the script name, and the tool.",
            "Read on what evidence the earlier case was closed."
          ],
          "traps": [
            "The same script name can hold new content. Compare the hash or the text.",
            "Attackers like tools that already have an exception."
          ],
          "coverage": "The search covered the SIEM or SOAR and the ticket system, for at least the last 30 days",
          "answers": [
            { "id": "same", "label": "Yes, and the old conclusion was well founded and fits this case", "go": "baseline", "finding": "The same activity was seen before. The earlier conclusion was based on evidence and fits this case." },
            { "id": "doubtful", "label": "Yes, but the old conclusion is weak or does not fit", "go": "baseline", "finding": "The same activity was seen before, but the earlier conclusion is not well supported or does not fit this case." },
            { "id": "none", "label": "Nothing found", "go": "baseline", "finding": "No earlier alert or case was found for this host, account, or command.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "baseline", "gap": "Past alerts and tickets could not be searched." }
          ]
        },
        "baseline": {
          "level": 1,
          "title": "Normal here?",
          "ask": "Is this command normal for this account, this host, and others like it?",
          "why": "An administrator who runs it every day and an accountant who runs it once are two different cases.",
          "how": [
            "Search the last 30 days for the same command pattern on this host, on similar hosts, and by this account.",
            "Compare the time, the parent, and the account with the usual runs.",
            "Check for software that brings such commands with it: management agents, developer tools, AI assistants, security scanners."
          ],
          "traps": [
            "Normal for the tool is not normal for the account. Check both.",
            "If the attacker was there before the 30 days started, the bad activity is part of the baseline."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.process.commandline", "label": "Command lines that match a pattern", "use": ["process", "host", "user"], "lookFor": "The same pattern in the last 30 days, with its parent and account." }
          ],
          "coverage": "Process logs with command lines hold about 30 days for this host and its peers",
          "answers": [
            { "id": "normal", "label": "Yes, a regular pattern with the same parent and account", "go": "reason", "finding": "The command is a regular pattern, with the same parent and account." },
            { "id": "peers", "label": "New here, but normal on similar hosts or for the same role", "go": "reason", "finding": "The command is new for this host or account, but common among its peers." },
            { "id": "unusual", "label": "No, nothing like it was found before", "go": "reason", "finding": "Nothing like this command was found earlier for this host, this account, or its peers.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "reason", "gap": "There was no history to compare with." }
          ]
        },
        "reason": {
          "level": 1,
          "sameAs": "generic.alert/reason",
          "title": "Verified business reason",
          "ask": "Is there a verified business reason for exactly this activity?",
          "why": "Admin scripts, remote support tools, and AI agents look like attacks. Attackers use the same ones. Only the owner can settle it.",
          "how": [
            "Look for a change ticket, a scheduled job, or a support case that names this host, account, and time.",
            "Ask the person behind the account about the exact command. Use the phone, or go there.",
            "For a remote support tool, ask the help desk whether they use this product, and had a session at this time.",
            "For an AI agent, find out who gave it the task, and what it was allowed to do.",
            "Record who confirmed it and when, on the Conclude page."
          ],
          "traps": [
            "\"We use that tool\" does not confirm this session. Ask for the ticket or the technician.",
            "A user may have let in someone who only claimed to be the help desk. Ask who called whom."
          ],
          "answers": [
            { "id": "verified", "label": "Yes, confirmed, and it covers exactly this activity", "go": "outcome:benign", "finding": "The activity is authorized, and the confirmation covers this command, host, account, and time." },
            { "id": "claimed", "label": "Someone says so, but it is not confirmed or does not fully match", "go": "around", "finding": "A business reason was suggested, but it is not confirmed or does not cover all of the activity.", "assumption": true },
            { "id": "none", "label": "No reason found", "go": "around", "finding": "No business reason was found for this activity." },
            { "id": "unknown", "label": "Can't tell", "go": "around", "gap": "Nobody who could confirm or deny a business reason has answered yet." }
          ]
        },
        "around": {
          "level": 2,
          "title": "Before and after",
          "ask": "What happened before and after, on the same host and account?",
          "why": "One command is a word. The commands around it are the sentence.",
          "how": [
            "Read at least one hour before: a logon, a message, a download, or an opened document.",
            "Read several hours after: files written, addresses contacted, new accounts, tasks, services, or changed settings.",
            "Compare what the command tried to do with what happened. Did it work?",
            "Add the important events to the timeline, in UTC."
          ],
          "traps": [
            "No results does not mean nothing happened. Check that the host sent logs at that time.",
            "A gap right after the command can mean that the logging was stopped."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.timeline.host", "label": "Everything on one host around a time", "use": ["host"], "lookFor": "What led to the command, and anything new right after it." },
            { "app": "totalhunt", "recipe": "endpoint.defense.tampering", "label": "Security tools stopped, exclusions, cleared logs", "use": ["host"], "lookFor": "Stopped tools, new exclusions, and cleared logs." },
            { "app": "totalhunt", "recipe": "endpoint.network.by-indicator", "label": "Devices that contacted an address or domain", "use": ["domain", "ip"], "lookFor": "Connections to the address in the command." }
          ],
          "coverage": "Process, file, and network events cover this host for the whole time range",
          "answers": [
            { "id": "attack", "label": "Activity that fits an attack", "go": "secrets", "finding": "Activity before or after the command fits an attack.", "urgent": ["active"] },
            { "id": "failed", "label": "The command failed or was blocked, and nothing followed", "go": "secrets", "finding": "The command failed or was blocked, and no related activity followed.", "absence": true },
            { "id": "harmless", "label": "Activity that fits a harmless explanation", "go": "secrets", "finding": "Activity before and after the command fits a harmless explanation." },
            { "id": "nothing", "label": "Nothing related found", "go": "secrets", "finding": "No related activity was found before or after the command.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "secrets", "gap": "Activity before and after the command could not be checked." }
          ]
        },
        "secrets": {
          "level": 2,
          "title": "Passwords exposed?",
          "ask": "Could the command, or the account behind it, have exposed passwords?",
          "why": "With one good password the attacker leaves this host, and the next alert is somewhere else.",
          "how": [
            "Check for access to the memory of the sign-in process (LSASS), to the user database, to browser data, or to files with passwords.",
            "List every account that was signed in to the host at that time.",
            "If the command line itself holds a password, treat that password as leaked."
          ],
          "traps": [
            "Password theft can use a system tool and leave no unknown file.",
            "A service account that is used on many hosts opens all of them."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.logon.activity", "label": "Local, remote, and RDP logons on a host", "use": ["host"], "lookFor": "Every account with a session on this host." },
            { "app": "totalhunt", "recipe": "endpoint.process.commandline", "label": "Command lines that match a pattern", "use": ["host"], "lookFor": "Commands that read password stores or make memory dumps." }
          ],
          "coverage": "The endpoint product records access to LSASS and to password stores on this host",
          "answers": [
            { "id": "yes", "label": "Yes, there is evidence", "go": "others", "finding": "Passwords or sessions on the host were taken.", "urgent": ["active"] },
            { "id": "possible", "label": "No direct evidence, but it had the rights to do it", "go": "others", "finding": "The process had the rights to take passwords, so the accounts on this host are assumed to be exposed.", "assumption": true },
            { "id": "none", "label": "No access to passwords was found", "go": "others", "finding": "No access to stored passwords or to the memory of the sign-in process was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "others", "gap": "Whether passwords were exposed could not be checked." }
          ]
        },
        "others": {
          "level": 2,
          "title": "Other hosts",
          "ask": "Do other hosts or accounts show the same command, tool, or address?",
          "why": "Attackers repeat what works. The same command on five hosts shows you their way.",
          "how": [
            "Search all hosts for the part of the command that does not change, for the tool, and for the address.",
            "Search for the same account on hosts that it does not normally use.",
            "Search for the technique too, with another tool."
          ],
          "traps": [
            "Only alerts were searched, not logs. Other hosts may have no alert.",
            "The same command on all hosts at the same minute is probably a management tool. Find out which one."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.process.commandline", "label": "Command lines that match a pattern", "use": ["process"], "lookFor": "The same pattern on other hosts." },
            { "app": "totalhunt", "recipe": "endpoint.network.by-indicator", "label": "Devices that contacted an address or domain", "use": ["domain", "ip"], "lookFor": "Other hosts that contacted the address in the command." }
          ],
          "coverage": "The search covered process logs of all hosts, not only alerts",
          "answers": [
            { "id": "more", "label": "Yes, others show signs of an attack", "go": "verdict", "finding": "Other hosts or accounts show the same signs of an attack.", "urgent": ["active"] },
            { "id": "common", "label": "Yes, widely, and it belongs to a known tool or rollout", "go": "verdict", "finding": "The same command appears widely and belongs to a known tool or rollout." },
            { "id": "none", "label": "No others found", "go": "verdict", "finding": "No other host or account with the same command, tool, or address was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "verdict", "gap": "Whether other hosts are affected could not be checked." }
          ]
        },
        "verdict": {
          "level": 2,
          "title": "What the evidence supports",
          "record": false,
          "ask": "Read your statement again. What does the evidence support?",
          "why": "The tool settles nothing, because both sides use it. The account, the origin, and what followed decide it.",
          "how": [
            "Compare the evidence with both lists: what you expected if malicious, and if harmless.",
            "Look at the gaps. Could one of them change the answer?",
            "If someone else controls the host or the account, continue with level 3. Contain now, do not wait for it."
          ],
          "traps": [
            "Not finding an owner is not proof of an attack. \"Inconclusive\" with a clear list of what is missing is a good result.",
            "\"Probably IT\" is not proof of a harmless cause either."
          ],
          "answers": [
            { "id": "malicious", "label": "An attack: find out how far it went", "go": "origin", "finding": "The evidence supports that an attacker ran the command.", "urgent": ["active"] },
            { "id": "stopped", "label": "An attack that was stopped at the first command", "go": "stopped", "finding": "The evidence supports an attack that was stopped at the first command." },
            { "id": "benign", "label": "The rule was right, and the activity is authorized", "go": "outcome:benign", "finding": "The evidence supports authorized activity." },
            { "id": "false", "label": "The rule matched something it should not", "go": "outcome:false-positive", "finding": "The evidence shows that the rule matched something it was not meant to catch." },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:inconclusive", "gap": "The evidence does not separate the possible explanations." }
          ]
        },
        "stopped": {
          "level": 2,
          "title": "Was it really stopped?",
          "ask": "Is it certain that nothing got past the block?",
          "why": "The command was not the start. Something launched it, and that something may still be there.",
          "how": [
            "Name what started the command, and check that it is gone: the document, the script, the task, or the remote session.",
            "Check for a second try with another tool or on another host.",
            "Check that no other command of the same user or parent worked."
          ],
          "traps": [
            "If a person was at the keyboard, one blocked command does not send them away."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.process.tree", "label": "A process, its parents, and its children", "use": ["host"], "lookFor": "Other children of the same parent." },
            { "app": "totalhunt", "recipe": "endpoint.persistence.changes", "label": "New services, scheduled tasks, and run keys", "use": ["host"], "lookFor": "A task or service that would start the command again." }
          ],
          "coverage": "Process logs cover the host and the account from the first event until now",
          "answers": [
            { "id": "clean", "label": "Yes, the starting point is gone, and nothing else ran", "go": "outcome:malicious", "finding": "What started the command is gone, and no other command of the attacker was found.", "absence": true },
            { "id": "more", "label": "No, something else ran or is left", "go": "origin", "finding": "Something else ran, or the starting point is still there.", "urgent": ["active"] },
            { "id": "unknown", "label": "Can't tell", "go": "origin", "gap": "Whether anything got past the block is unknown." }
          ]
        },
        "origin": {
          "level": 3,
          "title": "How they got in",
          "ask": "How did the attacker come to run commands here?",
          "why": "The command shows where they are. The way in shows what you have to close.",
          "how": [
            "Work back from the first bad command on any host, not from the alert.",
            "Content: look for a message, a download, or a page that had the user paste a command.",
            "Remote: find the host and the account it came from, and continue there.",
            "Service: check whether the web server or application was attacked, and which version it had."
          ],
          "traps": [
            "If the command came from another host, this host is not the start. Follow the chain until it leaves your network.",
            "The first event you can see may only be the oldest one that the logs still hold."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.timeline.host", "label": "Everything on one host around a time", "use": ["host"], "lookFor": "The first unusual event on the host." },
            { "app": "totalhunt", "recipe": "endpoint.logon.activity", "label": "Local, remote, and RDP logons on a host", "use": ["host", "user"], "lookFor": "The host and account that the first remote session came from." }
          ],
          "vendor": [
            "ATT&CK: T1204.004 Malicious Copy and Paste, T1021.001 Remote Desktop Protocol, T1021.002 SMB/Windows Admin Shares, T1047 Windows Management Instrumentation."
          ],
          "answers": [
            { "id": "content", "label": "Something that the user opened, ran, or pasted", "go": "spread", "finding": "Evidence shows that the attacker got in through something the user opened, ran, or pasted." },
            { "id": "account", "label": "A stolen account, through a remote connection", "go": "spread", "finding": "Evidence shows that the attacker used a stolen account for a remote connection.", "urgent": ["active"] },
            { "id": "service", "label": "An attacked service or application", "go": "spread", "finding": "Evidence shows that the attacker got in through an attacked service or application.", "urgent": ["active"] },
            { "id": "support", "label": "A remote support tool that a person was talked into", "go": "spread", "finding": "Evidence shows that a person was talked into giving remote access.", "urgent": ["active"] },
            { "id": "likely", "label": "There is a likely way, but no evidence", "go": "spread", "finding": "There is a likely way in, but no direct evidence.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "spread", "gap": "How the attacker got in is unknown, so the way in may still be open." }
          ]
        },
        "spread": {
          "level": 3,
          "title": "How far it went",
          "ask": "Which other hosts, accounts, or data did they reach?",
          "why": "Containment that misses one host lets the attacker return.",
          "how": [
            "Follow the logons from each affected host and account, step by step, until nothing new appears.",
            "For each new host, ask the same questions: what ran, as whom, and what followed.",
            "Look for large transfers, and for opened shares and databases."
          ],
          "traps": [
            "Stopping at the first clean host. Follow the accounts as well as the hosts.",
            "A logon with a stolen password looks normal. The time and the source host are what is wrong."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.logon.activity", "label": "Local, remote, and RDP logons on a host", "use": ["host", "user"], "lookFor": "Logons from an affected host to others." },
            { "app": "totalhunt", "recipe": "network.egress.volume", "label": "Unusual outbound volume", "use": ["host"], "lookFor": "Large transfers after the first bad command." }
          ],
          "vendor": [
            "Canada: under the federal private-sector law (PIPEDA), a breach that creates a real risk of significant harm must be reported to the Privacy Commissioner, and the affected people told, as soon as feasible. A record is kept of every breach. Quebec has its own law, with prompt notice to the Commission d'accès à l'information and a register. Other rules can apply to public bodies, health data, and some provinces. Legal or privacy decides."
          ],
          "coverage": "Logon and process logs cover every affected host and account since the first bad event",
          "answers": [
            { "id": "hosts", "label": "Yes, other hosts or accounts", "go": "foothold", "finding": "The attacker reached other hosts or accounts.", "urgent": ["active"] },
            { "id": "data", "label": "Yes, sensitive data was opened or copied", "go": "foothold", "finding": "The attacker opened or copied sensitive data. Legal or privacy must be told.", "urgent": ["sensitive"] },
            { "id": "none", "label": "Nothing beyond this host was found", "go": "foothold", "finding": "No activity of the attacker beyond this host was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "foothold", "gap": "How far the attacker got is unknown." }
          ]
        },
        "foothold": {
          "level": 3,
          "title": "Ways to come back",
          "ask": "Did they leave a way to come back?",
          "why": "Many attackers add their way back within the first commands.",
          "how": [
            "Hosts: new services, scheduled tasks, run keys, local users, and remote access tools.",
            "Accounts: new members of administrator groups, new accounts, and new MFA methods.",
            "Settings: exclusions in the security product, open firewall rules, and remote access that was switched on."
          ],
          "traps": [
            "A task with a name like a system task is easy to miss. Look at the creation time, not the name.",
            "Finding one does not mean that you found all of them."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.persistence.changes", "label": "New services, scheduled tasks, and run keys", "use": ["host"], "lookFor": "Anything created after the first bad command." },
            { "app": "totalhunt", "recipe": "endpoint.defense.tampering", "label": "Security tools stopped, exclusions, cleared logs", "use": ["host"], "lookFor": "Exclusions and switched off protection." },
            { "app": "totalhunt", "recipe": "identity.account.changes", "label": "MFA, password, and role changes", "use": ["user"], "lookFor": "New roles, group members, and MFA methods." }
          ],
          "vendor": [
            "ATT&CK: T1053.005 Scheduled Task, T1543.003 Windows Service, T1547.001 Registry Run Keys, T1219 Remote Access Tools, T1685 Disable or Modify Tools."
          ],
          "coverage": "Every affected host and account was checked, since the first bad event",
          "answers": [
            { "id": "found", "label": "Yes, at least one was found", "go": "after", "finding": "The attacker left at least one way to come back.", "urgent": ["active"] },
            { "id": "none", "label": "None found", "go": "after", "finding": "No way for the attacker to come back was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "after", "gap": "Whether the attacker left a way to come back could not be checked." }
          ]
        },
        "after": {
          "level": 3,
          "title": "Quiet after containment?",
          "ask": "Is there new activity after containment?",
          "why": "A person whose access was cut tries the next one. If nobody tries, you probably found them all.",
          "how": [
            "Finish the containment steps under Urgent first, and write down when each was done.",
            "Then search again for the command pattern, the addresses, and the accounts, on all hosts.",
            "Search again after a day."
          ],
          "traps": [
            "Containing one host while others stay open warns the attacker. Contain all known hosts and accounts together."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.process.commandline", "label": "Command lines that match a pattern", "use": ["process"], "lookFor": "The same pattern after the containment time." }
          ],
          "coverage": "All containment steps are done, and the logs cover at least several hours since then",
          "answers": [
            { "id": "new", "label": "Yes, there is new activity", "go": "follow", "finding": "New suspicious activity appeared after containment, so a way in is still open.", "urgent": ["active"] },
            { "id": "quiet", "label": "No new activity found", "go": "follow", "finding": "No new suspicious activity was found after containment.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "follow", "gap": "Containment is not finished, or there was no check after it." }
          ]
        },
        "follow": {
          "level": 3,
          "title": "What comes next",
          "ask": "Which follow-up needs its own investigation?",
          "why": "The commands are explained. A stolen account or a phishing message goes on without this host.",
          "how": [
            "If passwords were exposed, or an account was used for remote access, take the account first.",
            "If several apply, come back here for the rest.",
            "Record each affected account and host under Entities. They stay in the case."
          ],
          "traps": [
            "An account that can sign in to cloud services stays usable after the host is isolated."
          ],
          "answers": [
            { "id": "account", "label": "An account that the attacker used or may have", "go": "playbook:identity.suspicious-signin", "else": "outcome:malicious", "finding": "An account may be in the hands of the attacker and needs its own investigation.", "urgent": ["active"] },
            { "id": "message", "label": "A message that others may have received", "go": "playbook:email.phishing", "else": "outcome:malicious", "finding": "The attack started with a message that others may have received, which needs its own investigation." },
            { "id": "nothing", "label": "None, or it was already investigated in this case", "go": "outcome:malicious", "finding": "No account or message is left to investigate." },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:malicious", "gap": "Whether an account was taken is unknown. End the sessions and reset the passwords of everyone who used the host." }
          ]
        }
      },
      "containment": {
        "preserve": [
          { "id": "save-command", "text": "Copy the full command line, the script, and the process tree, with times in UTC." },
          { "id": "save-state", "text": "Collect memory and a triage package from the host, if your tools and policy allow it.", "note": "Do it before any restart." },
          { "id": "save-host-logs", "text": "Export the process, logon, and script logs of the host, before they expire or someone clears them." }
        ],
        "contain": [
          { "id": "isolate-pc", "text": "Workstation: isolate it from the network with your EDR, and leave it powered on." },
          { "id": "isolate-critical", "text": "Server or domain controller: agree on it with the system owner and the incident lead first.", "note": "If isolation would stop the business, block accounts and network paths instead." },
          { "id": "cut-account", "text": "Disable the account that ran the command, or revoke its sessions and reset its password.", "note": "For a service account, agree on it with the owner first." },
          { "id": "cut-remote", "text": "End the remote session, and block the remote access tool and its addresses, if nobody in IT uses them." },
          { "id": "block-target", "text": "Block the addresses and files that the command names.", "note": "Check first that they are not shared services." },
          { "id": "all-together", "text": "If several hosts are affected, contain them at the same time, and talk about it by phone.", "note": "An attacker who notices moves on." }
        ]
      },
      "outcomes": {
        "malicious": {
          "needs": ["trigger", "ongoing", "stakes", "chain", "command", "program", "around", "secrets", "others", "origin", "spread", "foothold", "after", "follow"],
          "branches": [
            { "step": "origin", "needs": ["trigger", "ongoing", "stakes", "chain", "command", "program", "around", "secrets", "others", "origin", "spread", "foothold", "after", "follow"] },
            { "step": "stopped", "needs": ["trigger", "ongoing", "stakes", "chain", "command", "program", "around", "others", "stopped"] }
          ],
          "actions": [
            { "id": "rebuild", "text": "Rebuild the affected hosts from a trusted image.", "destroys": "All evidence on the disk is lost. Save what you need first." },
            { "id": "reset-exposed", "text": "Reset the passwords of all accounts that were signed in to the affected hosts.", "note": "Start with administrators and service accounts." },
            { "id": "close-origin", "text": "Close the way in: the message, the exposed service, the missing update, or the remote access tool." },
            { "id": "limit-tools", "text": "Ask whether the misused tool can be limited to the people who need it." }
          ]
        },
        "benign": {
          "needs": ["trigger", "chain", "command", "baseline", "reason"],
          "actions": [
            { "id": "document-job", "text": "Ask the owner to record the script or tool: name, hosts, account, and schedule." },
            { "id": "exact-exception", "text": "If it repeats, request an exception for this exact parent, command, account, and host group, with an end date." },
            { "id": "no-secrets", "text": "If the command line holds a password, ask the owner to change it and to store it safely." }
          ]
        },
        "false-positive": {
          "needs": ["trigger", "command", "program"],
          "actions": [
            { "id": "tune-pattern", "text": "Send the owner of the rule this command line, and the exact word or field that matched wrongly." },
            { "id": "test-pattern", "text": "Ask for a test that the changed rule still catches the bad case." }
          ]
        },
        "inconclusive": {
          "needs": ["trigger", "ongoing", "stakes", "chain", "command", "program", "history", "baseline", "reason", "around", "secrets", "others"],
          "actions": [
            { "id": "find-owner", "text": "Ask the owner of the host and of the account in writing, with a date for the answer." },
            { "id": "turn-on-logs", "text": "Ask for command line and script logging on this host, if it was missing." },
            { "id": "watch-command", "text": "Set up monitoring for the account, the host, and the command pattern, with a date for the next look." }
          ]
        }
      }
    }
  ]
});
