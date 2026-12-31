// The playbook for ransomware. Strict JSON between the parentheses, checked by cleanPlaybook in
// js/validation.js. The comments in playbook-generic-alert.js and playbook-identity-suspicious-signin.js explain the fields.
totaltriageData('playbook-endpoint-ransomware', {
  "schemaVersion": 1,
  "playbooks": [
    {
      "id": "endpoint.ransomware",
      "title": "Ransomware",
      "about": "Encrypted files, a ransom note, or the steps just before it, such as deleted shadow copies and stopped security tools.",
      "version": 3,
      "reviewed": "2026-12-31",
      "match": {
        "words": [
          "ransomware", "ransom", "ransom note", "encrypted", "encrypted files", "file encryption", "mass encryption", "mass file",
          "mass rename", "shadow copy", "shadow copies", "vssadmin", "wbadmin", "bcdedit", "backup deleted", "backups deleted",
          "inhibit system recovery", "data encrypted", "lockbit", "akira", "extortion", "double extortion", "decryptor"
        ],
        "entities": ["host", "file", "hash"]
      },
      "sources": [
        "https://www.cisa.gov/stopransomware/ransomware-guide",
        "https://www.cisa.gov/stopransomware/ive-been-hit-ransomware",
        "https://learn.microsoft.com/en-us/security/ransomware/incident-response-playbook-dart-ransomware-approach",
        "https://learn.microsoft.com/en-us/defender-xdr/playbook-responding-ransomware-m365-defender",
        "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password",
        "https://ofac.treasury.gov/media/912981/download?inline",
        "https://attack.mitre.org/techniques/T1486/",
        "https://attack.mitre.org/techniques/T1490/",
        "https://attack.mitre.org/techniques/T1685/",
        "https://attack.mitre.org/techniques/T1567/002/",
        "https://attack.mitre.org/techniques/T1003/001/",
        "https://www.cyber.gc.ca/en/guidance/ransomware-how-prevent-and-recover-itsap00099",
        "https://www.cyber.gc.ca/en/incident-management",
        "https://antifraudcentre-centreantifraude.ca/report-signalez-eng.htm",
        "https://www.priv.gc.ca/en/privacy-topics/privacy-for-businesses/privacy-breaches-at-your-business/gd_pb_201810/",
        "https://www.legisquebec.gouv.qc.ca/en/document/cs/p-39.1",
        "https://www.international.gc.ca/world-monde/international_relations-relations_internationales/sanctions/essential-informations-essentielles.aspx?lang=eng"
      ],
      "start": "trigger",
      "steps": {
        "trigger": {
          "level": 1,
          "sameAs": "generic.alert/trigger",
          "title": "What made it fire",
          "ask": "What exactly made this rule fire, or what did someone see?",
          "why": "A ransom note, a locked file share, and a deleted backup are different moments of the same attack. The moment tells you how much time you have.",
          "how": [
            "Write down what was seen first, on which host, by whom, and when in UTC.",
            "For an alert, open the rule: did it match many changed files, a deleted shadow copy, a known tool, or a stopped security service?",
            "Copy the text of the ransom note and the new file extension, if there are any.",
            "Add the hosts and accounts under Entities. Keep it short, and go on."
          ],
          "traps": [
            "The first host that was reported is often not the first one that was hit.",
            "Do not contact the attacker, and do not open links in the note."
          ],
          "fields": ["alertTitle", "alertSource", "alertTime", "behavior", "logic", "rawEvent", "entities"],
          "answers": [
            { "id": "known", "label": "I can say which event and which condition matched", "go": "ongoing", "finding": "The first sign and what raised the alert are identified." },
            { "id": "partly", "label": "I have the event, but the rule logic is hidden", "go": "ongoing", "finding": "The first sign is identified. The rule logic is not visible, so why it matched is inferred.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "ongoing", "gap": "What was seen first is unknown. Ask the person who reported it." }
          ]
        },
        "ongoing": {
          "level": 1,
          "sameAs": "generic.alert/ongoing",
          "title": "Still happening?",
          "ask": "Is it still happening, or has it been stopped?",
          "why": "If files are being encrypted now, isolate first and read on later. The steps are under Urgent.",
          "how": [
            "Look at a file share: are new files changing at this moment?",
            "Check whether more hosts report the same signs.",
            "Check whether the security product ended the process, on every host or only on one."
          ],
          "traps": [
            "Encryption that stopped on one host can go on from another one, through the network.",
            "Silence can mean that the attacker has finished, or that the logging stopped."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.timeline.host", "label": "Everything on one host around a time", "use": ["host"], "lookFor": "Files that are being changed or renamed now." }
          ],
          "answers": [
            { "id": "active", "label": "Yes, it is happening now", "go": "real", "finding": "Encryption or the activity around it was still in progress at the time of the check.", "urgent": ["active"] },
            { "id": "blocked", "label": "It was blocked before it took effect", "go": "real", "finding": "A control stopped it before files were encrypted." },
            { "id": "stopped", "label": "It happened and has stopped, or was remediated", "go": "real", "finding": "It took place, and the activity has stopped or was remediated." },
            { "id": "unknown", "label": "Can't tell", "go": "real", "gap": "Whether it is still in progress is unknown. Treat it as in progress until a source shows otherwise." }
          ]
        },
        "real": {
          "level": 1,
          "title": "Is it ransomware?",
          "ask": "What do the files and the host show?",
          "why": "A minute of checking avoids a false alarm. More than a minute is too long if the signs are clear.",
          "how": [
            "Try to open two or three changed files. Look for a note, and for a new extension.",
            "Look for the steps before it: shadow copies deleted, backup jobs or security tools stopped.",
            "Check for harmless causes: a backup or encryption product, a migration, or a mass rename."
          ],
          "traps": [
            "Attackers can lock data without any note, or steal it without encrypting anything.",
            "Virtual machines can be encrypted on the hypervisor. The guests then only look as if they had crashed."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.process.commandline", "label": "Command lines that match a pattern", "use": ["host"], "lookFor": "Commands that delete shadow copies, stop backups, or change the boot settings." },
            { "app": "totalhunt", "recipe": "endpoint.defense.tampering", "label": "Security tools stopped, exclusions, cleared logs", "use": ["host"], "lookFor": "Security tools that were stopped shortly before." }
          ],
          "vendor": [
            "ATT&CK: T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery.",
            "Windows tools that are often misused for it: vssadmin, wbadmin, bcdedit, wmic, and fsutil."
          ],
          "answers": [
            { "id": "encrypted", "label": "Files are encrypted, or there is a note", "go": "lead", "finding": "Files are encrypted, or a ransom note was found.", "urgent": ["ransomware"] },
            { "id": "before", "label": "Not yet, but the steps before it are there", "go": "lead", "finding": "No encrypted files were found, but steps that usually come before encryption took place.", "urgent": ["ransomware"] },
            { "id": "other", "label": "It looks like a known product or a planned job", "go": "planned", "finding": "The changes look like the work of a known product or a planned job.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "lead", "gap": "Whether files are encrypted is unknown. Treat it as ransomware until somebody has checked." }
          ]
        },
        "planned": {
          "level": 1,
          "title": "Planned job?",
          "ask": "Did the owner confirm the product or the job?",
          "why": "A backup tool that changes thousands of files looks like an attack. An attack can also use a real encryption tool.",
          "how": [
            "Call the owner of the product or the job. Ask about this host, this account, and this time.",
            "Check that the files can still be opened with the normal program.",
            "Record who confirmed it and when, on the Conclude page."
          ],
          "traps": [
            "Real encryption products of the system, such as BitLocker, are also used for blackmail. Ask who has the key."
          ],
          "answers": [
            { "id": "job", "label": "Yes, an authorized job or product", "go": "outcome:benign", "finding": "The owner confirmed that an authorized job or product changed the files at this time." },
            { "id": "wrong", "label": "Nothing was encrypted, and the rule was wrong", "go": "outcome:false-positive", "finding": "No file was encrypted, and the rule matched normal activity." },
            { "id": "no", "label": "No, nobody knows it", "go": "lead", "finding": "Nobody confirmed the activity, so it is treated as ransomware.", "urgent": ["ransomware"] },
            { "id": "unknown", "label": "Can't tell", "go": "lead", "gap": "Nobody could confirm the activity. Treat it as ransomware until somebody does." }
          ]
        },
        "lead": {
          "level": 1,
          "title": "Who is in charge?",
          "ask": "Is an incident lead in charge, on a safe channel?",
          "why": "This is too big for one analyst. Decisions about switching off a business need a person who may make them.",
          "how": [
            "Call the incident lead now. Say what is hit, since when, and what you need.",
            "Agree on a channel outside the company systems, such as phones or a separate meeting account.",
            "Ask the lead to bring in management, legal, the insurer, and outside help if you have a contract.",
            "Start a log with times in UTC: who decided what."
          ],
          "traps": [
            "Mail and chat of the company can be read by the attacker, or be down in an hour.",
            "A plan that is stored only on an encrypted server does not help. Ask for the printed copy."
          ],
          "answers": [
            { "id": "yes", "label": "Yes, with a safe channel", "go": "isolated", "finding": "An incident lead is in charge, and a channel outside the affected systems is used." },
            { "id": "partly", "label": "The lead knows, but there is no safe channel yet", "go": "isolated", "finding": "An incident lead was told, but no safe channel is in use yet." },
            { "id": "no", "label": "No, nobody is in charge yet", "go": "isolated", "finding": "Nobody is in charge yet. This has to happen now." },
            { "id": "unknown", "label": "Can't tell", "go": "isolated", "gap": "Whether an incident lead was told is unknown. Call them." }
          ]
        },
        "isolated": {
          "level": 1,
          "title": "Cut off?",
          "ask": "Are all affected systems cut off from the network?",
          "why": "Every connected system is a way for the encryption to travel.",
          "how": [
            "Isolate the affected hosts with your EDR, or pull the cable and leave the wireless network. Leave them powered on.",
            "If many are hit, cut the network at the switch, by segment.",
            "Cut the paths too: VPN, remote access tools, and links to other sites and suppliers.",
            "Isolate them together, not one after the other."
          ],
          "traps": [
            "Powering off loses what is in memory, perhaps also keys. Do it only if a device cannot be disconnected.",
            "An isolated host with a virtual machine platform under it is not isolated. Check the hypervisor.",
            "Isolating a domain controller or a server stops services. The incident lead decides, and decides fast."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "network.traffic.by-indicator", "label": "Firewall or proxy traffic to an indicator", "use": ["ip", "host"], "lookFor": "Connections from affected hosts after the time of isolation." }
          ],
          "vendor": [
            "Canada: the Cyber Centre says the same: take the devices offline, and do not power them down once they are isolated, so that evidence is kept (ITSAP.00.099)."
          ],
          "answers": [
            { "id": "all", "label": "Yes, all that we know of", "go": "core", "finding": "All systems known to be affected are cut off from the network." },
            { "id": "some", "label": "Only some of them", "go": "core", "finding": "Only some of the affected systems are cut off so far.", "urgent": ["active"] },
            { "id": "none", "label": "None yet", "go": "core", "finding": "No affected system is cut off yet. This has to happen now.", "urgent": ["active"] },
            { "id": "unknown", "label": "Can't tell", "go": "core", "gap": "Whether the affected systems are cut off is unknown." }
          ]
        },
        "core": {
          "level": 1,
          "title": "The most important systems",
          "ask": "Did it reach domain controllers, virtual machine hosts, or management tools?",
          "why": "Whoever controls these controls everything. It decides between a repair and a full rebuild.",
          "how": [
            "Check domain controllers, hypervisors, identity servers, software distribution, and remote management tools.",
            "Look for sign-ins of administrators to these systems from unusual hosts.",
            "Take at least one healthy domain controller off the network, together with the incident lead, so that a clean copy survives."
          ],
          "traps": [
            "Encryption that starts everywhere at the same minute was probably sent out through a management tool or a group policy.",
            "No encrypted file on a domain controller does not mean that the attacker was not on it."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.logon.activity", "label": "Local, remote, and RDP logons on a host", "use": ["host", "user"], "lookFor": "Logons of administrators to central systems, and from where." },
            { "app": "totalhunt", "recipe": "endpoint.persistence.changes", "label": "New services, scheduled tasks, and run keys", "use": ["host"], "lookFor": "New services or tasks on many hosts at the same time." }
          ],
          "vendor": [
            "Microsoft advises to isolate at least one, better two, known good domain controllers in every domain, and to disconnect or turn them off."
          ],
          "coverage": "Logon and process logs of the central systems were read, from before the first sign until now",
          "answers": [
            { "id": "yes", "label": "Yes, at least one", "go": "backups", "finding": "The attacker reached a central system, such as a domain controller, hypervisor, or management tool.", "urgent": ["privileged"] },
            { "id": "none", "label": "No sign of it was found", "go": "backups", "finding": "No sign of the attacker was found on the central systems.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "backups", "gap": "Whether the central systems were reached is unknown. Plan as if they were." }
          ]
        },
        "backups": {
          "level": 1,
          "title": "The backups",
          "ask": "Are there backups that the attacker could not reach?",
          "why": "Attackers look for the backups first. What is left of them decides how the next weeks go.",
          "how": [
            "Take the backup system off the network now, and stop automatic jobs. A new backup could replace a good one with encrypted files.",
            "Check from a clean computer: are the newest good copies there, and can they be read?",
            "Check who had access: do backup administrators use the same accounts as the domain?",
            "Pause the synchronization of cloud storage."
          ],
          "traps": [
            "\"The job was successful\" says nothing about the content. Somebody has to restore a file.",
            "Snapshots on the same storage can be deleted with the same account."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.logon.activity", "label": "Local, remote, and RDP logons on a host", "use": ["host"], "lookFor": "Logons to the backup server in the last weeks." }
          ],
          "answers": [
            { "id": "safe", "label": "Yes, offline or protected, and a test restore worked", "go": "history", "finding": "Backups that the attacker could not reach exist, and a test restore worked." },
            { "id": "untested", "label": "They seem to be there, but nobody tested them", "go": "history", "finding": "Backups seem to be intact, but no restore was tested.", "assumption": true },
            { "id": "hit", "label": "No, they were deleted, encrypted, or reachable", "go": "history", "finding": "The backups were deleted, encrypted, or within reach of the attacker." },
            { "id": "unknown", "label": "Can't tell", "go": "history", "gap": "The state of the backups is unknown." }
          ]
        },
        "history": {
          "level": 1,
          "sameAs": "generic.alert/history",
          "title": "Earlier signs",
          "ask": "Has anything fired before for these hosts or accounts?",
          "why": "Ransomware is the last step. The first ones may be in alerts that were closed days or weeks ago.",
          "how": [
            "Search the SIEM and SOAR for earlier alerts on the affected hosts and accounts, also closed ones.",
            "Look above all for malware that loads other malware, for stolen passwords, and for remote access tools.",
            "Search tickets for strange behavior: slow servers, locked accounts, a security tool that was off."
          ],
          "traps": [
            "An earlier \"cleaned\" malware alert may have been the way in.",
            "The attack can be much older than the oldest log that you have."
          ],
          "coverage": "The search covered the SIEM or SOAR and the ticket system, for at least the last 30 days",
          "answers": [
            { "id": "same", "label": "Yes, and the old conclusion was well founded and fits this case", "go": "statement", "finding": "Earlier alerts exist for these hosts or accounts. Their conclusions were based on evidence and fit this case." },
            { "id": "doubtful", "label": "Yes, but the old conclusion is weak or does not fit", "go": "statement", "finding": "Earlier alerts exist for these hosts or accounts, and their conclusions are weak or do not fit. They may show the start of the attack." },
            { "id": "none", "label": "Nothing found", "go": "statement", "finding": "No earlier alert or case was found for these hosts or accounts.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "statement", "gap": "Past alerts and tickets could not be searched." }
          ]
        },
        "statement": {
          "level": 1,
          "sameAs": "generic.alert/statement",
          "title": "Testable statement",
          "record": false,
          "ask": "Can you state what happened in a way that can be tested?",
          "why": "Many people will ask you what happened. One written sentence stops ten different versions.",
          "how": [
            "Write: this account ran this program on these hosts at this time, and files were encrypted from there.",
            "If malicious, expect some of these: an earlier break-in, a stolen administrator account, deleted backups, large transfers before the encryption.",
            "If harmless, expect: a planned job, one known program, files that still open, and no change to backups or security tools."
          ],
          "traps": [
            "Do not write \"no data was taken\" yet. Nobody knows it at this point."
          ],
          "fields": ["statement", "ifMalicious", "ifBenign"],
          "answers": [
            { "id": "written", "label": "Yes, it is written down", "go": "size", "finding": "A testable statement was written, with the evidence expected for each explanation." },
            { "id": "unknown", "label": "Can't tell", "go": "size", "gap": "The evidence did not allow a testable statement yet. Come back to it after the next checks." }
          ]
        },
        "size": {
          "level": 2,
          "title": "What is hit",
          "ask": "Do you have a full list of the affected systems and data?",
          "why": "Isolation, reporting, and recovery all work from this list.",
          "how": [
            "Search all hosts for the note, the extension, and the program that did it.",
            "Make three groups: encrypted, touched by the attacker, and checked without a finding.",
            "For each system, note what it does, who owns it, and which data it holds.",
            "Include cloud storage, virtual machines, and computers that are switched off or at home."
          ],
          "traps": [
            "A share can be encrypted from a computer that shows no sign itself. The file server is then the victim, not the source.",
            "A laptop that was off that night can bring the attacker back on Monday."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.file.by-hash", "label": "Where a file hash has been seen", "use": ["hash"], "lookFor": "Every host where the program was saved or run." },
            { "app": "totalhunt", "recipe": "search.any.keyword", "label": "Where a value appears, across every table", "use": ["file", "host"], "lookFor": "The name of the note or the new extension." }
          ],
          "answers": [
            { "id": "complete", "label": "Yes, and it is not growing", "go": "source", "finding": "The affected systems and data are listed, and the list has stopped growing." },
            { "id": "growing", "label": "Not yet, new ones keep appearing", "go": "source", "finding": "New affected systems are still being found.", "urgent": ["active"] },
            { "id": "unknown", "label": "Can't tell", "go": "source", "gap": "Which systems are affected is unknown." }
          ]
        },
        "source": {
          "level": 2,
          "title": "Where it ran",
          "ask": "Which host and which account did the encryption?",
          "why": "Stop the source, and the shares stop changing. The account tells you which password the attacker has.",
          "how": [
            "On an encrypted share, look at the owner of the note and of the changed files. It often names the account.",
            "Find the sessions of that account on the file server, and the host they came from.",
            "On that host, find the program, its parent, and the logon before it."
          ],
          "traps": [
            "The account belongs to a person who probably did nothing. It was stolen.",
            "There may be several sources, one for each part of the network."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.logon.activity", "label": "Local, remote, and RDP logons on a host", "use": ["host", "user"], "lookFor": "Sessions on the file server when the files changed." },
            { "app": "totalhunt", "recipe": "endpoint.process.tree", "label": "A process, its parents, and its children", "use": ["host"], "lookFor": "The program that changed the files, and what started it." }
          ],
          "answers": [
            { "id": "known", "label": "Yes, both are known", "go": "evidence", "finding": "The host and the account that did the encryption are known." },
            { "id": "part", "label": "Only one of them", "go": "evidence", "finding": "Only the host or the account that did the encryption is known." },
            { "id": "likely", "label": "There is a likely one, but no evidence", "go": "evidence", "finding": "There is a likely source of the encryption, but no direct evidence.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "evidence", "gap": "Where the encryption ran from is unknown, so it may start again." }
          ]
        },
        "evidence": {
          "level": 2,
          "title": "Evidence saved?",
          "ask": "Is the evidence saved before anyone rebuilds?",
          "why": "The pressure to rebuild is high. Without evidence, nobody can say how they got in or what they took.",
          "how": [
            "Save memory and a disk image from a few typical hosts, and from the source.",
            "Save the note, some encrypted files, and the program.",
            "Export firewall, VPN, sign-in, and endpoint logs now. Some are overwritten within days.",
            "For virtual and cloud systems, take a snapshot."
          ],
          "traps": [
            "Rebuilding over the only encrypted copy also ends the chance to decrypt it later.",
            "The insurer or the police may want the evidence before you rebuild. Ask first."
          ],
          "answers": [
            { "id": "yes", "label": "Yes, for the source and typical hosts", "go": "variant", "finding": "Memory, disk images, samples, and logs were saved for the source and for typical hosts." },
            { "id": "partly", "label": "Only a part", "go": "variant", "finding": "Only a part of the evidence was saved." },
            { "id": "lost", "label": "No, systems were already rebuilt or switched off", "go": "variant", "finding": "Evidence was lost, because systems were already rebuilt or switched off." },
            { "id": "unknown", "label": "Can't tell", "go": "variant", "gap": "Whether evidence was saved is unknown. Stop rebuilding until it is known." }
          ]
        },
        "variant": {
          "level": 2,
          "title": "Which ransomware",
          "ask": "Do you know which ransomware it is, and whether a decryption tool exists?",
          "why": "The name leads to reports about how this group gets in, what they steal, and whether files can be recovered.",
          "how": [
            "Compare the note, the extension, and the hash with public reports.",
            "Ask the police and your response partner. They may know a decryption tool that is not public.",
            "Read what the group usually does before the encryption, and look for it here."
          ],
          "traps": [
            "Do not upload the note or a sample to a public site if it names your company.",
            "Decryption tools from an unknown site can be malware. Test each one on a copy.",
            "The same program is used by different groups. The way in can differ from the reports."
          ],
          "tools": [
            { "app": "totalosint", "label": "Look up indicators", "use": ["hash", "domain"], "lookFor": "Reports that name the group and its usual tools." }
          ],
          "vendor": [
            "Canada: report it to the local police, to the Canadian Anti-Fraud Centre (reportcyberandfraud.canada.ca or 1-888-495-8501), and to the Canadian Centre for Cyber Security (My Cyber Portal or contact@cyber.gc.ca)."
          ],
          "answers": [
            { "id": "tool", "label": "Yes, and a tool exists", "go": "theft", "finding": "The ransomware is identified, and a decryption tool exists." },
            { "id": "none", "label": "Yes, and no tool was found", "go": "theft", "finding": "The ransomware is identified, and no decryption tool was found." },
            { "id": "notyet", "label": "Not identified yet", "go": "theft", "finding": "The ransomware is not identified yet." },
            { "id": "unknown", "label": "Can't tell", "go": "theft", "gap": "Whether the ransomware can be identified was not checked." }
          ]
        },
        "theft": {
          "level": 2,
          "title": "Was data taken?",
          "ask": "Is there evidence that data left before the encryption?",
          "why": "Many groups steal first and threaten to publish. Good backups do not help against that.",
          "how": [
            "Look for large transfers in the days and weeks before the encryption, also at night.",
            "Look for copy tools and archives on file servers, such as Rclone or large ZIP files.",
            "Read what the note claims, and ask for the leak site to be watched by someone who may do that.",
            "Tell legal now what you know and what you do not know. Deadlines can be running."
          ],
          "traps": [
            "\"No evidence of theft\" is worth little if nobody records outgoing traffic. Say which logs you read.",
            "The attacker's claim is not proof, and their silence is not either."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "network.egress.volume", "label": "Unusual outbound volume", "use": ["host"], "lookFor": "Large transfers from file servers in the last weeks." },
            { "app": "totalhunt", "recipe": "endpoint.process.commandline", "label": "Command lines that match a pattern", "use": ["host"], "lookFor": "Copy and archive tools on servers." },
            { "app": "totalhunt", "recipe": "cloud.storage.access", "label": "Bulk reads or downloads from storage", "use": ["user"], "lookFor": "Bulk downloads from cloud storage." }
          ],
          "vendor": [
            "Canada: under the federal private-sector law (PIPEDA), a breach that creates a real risk of significant harm must be reported to the Privacy Commissioner, and the affected people told, as soon as feasible. A record is kept of every breach. Quebec has its own law, with prompt notice to the Commission d'accès à l'information and a register. Other rules can apply to public bodies, health data, and some provinces. Legal or privacy decides.",
            "ATT&CK: T1567.002, Exfiltration to Cloud Storage. CISA names Rclone, Rsync, and web storage services as common tools."
          ],
          "coverage": "Outgoing traffic was recorded for the affected servers, for at least some weeks before the encryption",
          "answers": [
            { "id": "yes", "label": "Yes, or the attacker showed samples", "go": "verdict", "finding": "Evidence shows that data was taken before the encryption. Legal or privacy must be told.", "urgent": ["sensitive"] },
            { "id": "none", "label": "No evidence found", "go": "verdict", "finding": "No evidence of data theft was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "verdict", "gap": "Whether data was taken could not be checked. Tell legal that it is possible." }
          ]
        },
        "verdict": {
          "level": 2,
          "title": "What the evidence supports",
          "record": false,
          "ask": "Read your statement again. What does the evidence support?",
          "why": "The work goes on in any case. This answer decides what is reported, and to whom.",
          "how": [
            "Compare the evidence with both lists: what you expected if malicious, and if harmless.",
            "Look at the gaps. Tell the incident lead which of them could change the answer.",
            "If it was an attack, continue with level 3 before anything is restored."
          ],
          "traps": [
            "An attack that was stopped before the encryption is still a break-in. The attacker had access to get that far."
          ],
          "answers": [
            { "id": "malicious", "label": "An attack, also if it was stopped before the encryption", "go": "entry", "finding": "The evidence supports a ransomware attack.", "urgent": ["ransomware"] },
            { "id": "benign", "label": "An authorized job or test", "go": "outcome:benign", "finding": "The evidence supports an authorized job or test." },
            { "id": "false", "label": "The rule matched normal activity", "go": "outcome:false-positive", "finding": "The evidence shows that the rule matched normal activity." },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:inconclusive", "gap": "The evidence does not separate the possible explanations." }
          ]
        },
        "entry": {
          "level": 3,
          "title": "How they got in",
          "ask": "How did the attacker first get into the network?",
          "why": "If you restore before you close the way in, it happens again.",
          "how": [
            "Work back from the source host: which logon, from which host, with which account?",
            "Check the usual ways: remote access without MFA, an unpatched VPN or web server, phishing, earlier malware, a supplier's access.",
            "Compare the date with the backups. A copy from after the break-in can hold the attacker's tools."
          ],
          "traps": [
            "The first encrypted host and the first entered host are rarely the same.",
            "An access that was bought from another criminal can be months old."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.logon.activity", "label": "Local, remote, and RDP logons on a host", "use": ["host", "user"], "lookFor": "The first logon from an unusual host or address." },
            { "app": "totalhunt", "recipe": "identity.signin.by-ip", "label": "Every account seen from an address", "use": ["ip"], "lookFor": "Accounts that signed in from the address of the attacker." },
            { "app": "totalhunt", "recipe": "endpoint.timeline.host", "label": "Everything on one host around a time", "use": ["host"], "lookFor": "The first unusual event on the first host." }
          ],
          "answers": [
            { "id": "remote", "label": "Remote access or VPN with a stolen account", "go": "accounts", "finding": "Evidence shows that the attacker got in through remote access with a stolen account." },
            { "id": "service", "label": "An unpatched or exposed system", "go": "accounts", "finding": "Evidence shows that the attacker got in through an unpatched or exposed system." },
            { "id": "user", "label": "Phishing, or malware on a computer", "go": "accounts", "finding": "Evidence shows that the attacker got in through phishing or malware on a computer." },
            { "id": "partner", "label": "A supplier's or partner's access", "go": "accounts", "finding": "Evidence shows that the attacker got in through the access of a supplier or partner." },
            { "id": "likely", "label": "There is a likely way, but no evidence", "go": "accounts", "finding": "There is a likely way in, but no direct evidence.", "assumption": true },
            { "id": "unknown", "label": "Can't tell", "go": "accounts", "gap": "How the attacker got in is unknown, so the way in may still be open." }
          ]
        },
        "accounts": {
          "level": 3,
          "title": "Which accounts they have",
          "ask": "Which accounts does the attacker control?",
          "why": "Passwords are how they moved, and how they would come back.",
          "how": [
            "List every account that was used on affected hosts, with service accounts and local administrators.",
            "Look for new accounts, and for new members of administrator groups.",
            "Check whether the database of the domain was copied. Then every password in the domain counts as stolen.",
            "Plan the resets with the identity team, in the right order."
          ],
          "traps": [
            "Resetting users while the attacker still controls the domain gives them the new passwords.",
            "Accounts of the cloud, the backup system, the hypervisor, and network devices are not in the domain. Reset them too."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "identity.account.changes", "label": "MFA, password, and role changes", "use": ["user"], "lookFor": "New accounts, roles, and group members." },
            { "app": "totalhunt", "recipe": "endpoint.logon.activity", "label": "Local, remote, and RDP logons on a host", "use": ["user"], "lookFor": "Hosts where the stolen accounts were used." }
          ],
          "vendor": [
            "Active Directory: the krbtgt password has to be reset twice. Microsoft's general procedure waits at least 10 hours between the two, and its ransomware guide does both in quick succession. The identity team decides which one fits.",
            "ATT&CK: T1003.001 LSASS Memory."
          ],
          "answers": [
            { "id": "domain", "label": "The whole domain, or an administrator of it", "go": "foothold", "finding": "The attacker controls the domain or an account that administers it, so all of its passwords count as stolen.", "urgent": ["privileged"] },
            { "id": "some", "label": "Some known accounts", "go": "foothold", "finding": "The attacker controls some known accounts, and no sign of control over the domain was found." },
            { "id": "unknown", "label": "Can't tell", "go": "foothold", "gap": "Which accounts the attacker controls is unknown. Plan as if they control the domain." }
          ]
        },
        "foothold": {
          "level": 3,
          "title": "Ways to come back",
          "ask": "Are the attacker's ways to come back found and closed?",
          "why": "They planned for being discovered.",
          "how": [
            "Look for services, scheduled tasks, run keys, group policies, and remote access tools, on all systems, not only the encrypted ones.",
            "Look for new firewall rules, VPN accounts, and tunnels.",
            "Check cloud accounts, app consents, and keys.",
            "Check hosts that were not encrypted. The attacker may have kept one on purpose."
          ],
          "traps": [
            "A remote support tool that your IT also uses is easy to miss. Check which server it connects to."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.persistence.changes", "label": "New services, scheduled tasks, and run keys", "use": ["host"], "lookFor": "Anything created since the break-in, on all hosts." },
            { "app": "totalhunt", "recipe": "endpoint.defense.tampering", "label": "Security tools stopped, exclusions, cleared logs", "use": ["host"], "lookFor": "Exclusions and stopped tools that are still in place." }
          ],
          "coverage": "All systems were searched, not only the encrypted ones, since the date of the break-in",
          "answers": [
            { "id": "closed", "label": "Yes, at least one was found, and all known ones are closed", "go": "restore", "finding": "Ways for the attacker to come back were found, and all known ones are closed." },
            { "id": "open", "label": "Yes, and not all are closed", "go": "restore", "finding": "Ways for the attacker to come back were found, and not all are closed.", "urgent": ["active"] },
            { "id": "none", "label": "None found", "go": "restore", "finding": "No way for the attacker to come back was found.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "restore", "gap": "Whether the attacker left a way to come back could not be checked." }
          ]
        },
        "restore": {
          "level": 3,
          "title": "Safe to restore?",
          "ask": "Is it safe to restore now?",
          "why": "Restoring into a network that the attacker still controls costs you the backups as well.",
          "how": [
            "Restore into a separate, clean network, not into the old one.",
            "Choose copies from before the break-in, or check them for the attacker's tools first.",
            "Restore identity systems first, then what the business needs most.",
            "Reset the passwords, close the way in, and update the systems before they are connected again."
          ],
          "traps": [
            "Keep a copy of the encrypted files. A decryption tool may appear next year.",
            "A paid ransom does not guarantee working files. Payment is a decision for management with legal, because it can also break sanctions law."
          ],
          "vendor": [
            "Canada: the Cyber Centre says to contact the local police, and that paying does not guarantee access to your data. Canadian sanctions law applies to everyone in Canada and to Canadians abroad, so legal checks who would be paid.",
            "United States: a payment to a sanctioned group can lead to penalties, also if the payer did not know who it was (OFAC advisory, September 2021)."
          ],
          "answers": [
            { "id": "ready", "label": "Yes: clean network, checked copies, way in closed", "go": "after", "finding": "Recovery uses a clean network and checked copies, and the way in is closed." },
            { "id": "early", "label": "Recovery started before that", "go": "after", "finding": "Recovery started before the way in was closed or the copies were checked.", "urgent": ["active"] },
            { "id": "waiting", "label": "Not yet, recovery is waiting", "go": "after", "finding": "Recovery has not started, because the conditions are not met yet." },
            { "id": "unknown", "label": "Can't tell", "go": "after", "gap": "Whether recovery is safe is unknown. Ask the incident lead to hold it until it is checked." }
          ]
        },
        "after": {
          "level": 3,
          "title": "Quiet after containment?",
          "ask": "Is there new activity of the attacker?",
          "why": "Many victims are attacked again. Watch the first weeks after the recovery more closely than any other time.",
          "how": [
            "Watch restored systems with a working security product from the first minute.",
            "Search daily for the addresses, tools, and accounts of the attacker.",
            "Watch for messages and calls from the attacker to staff, customers, or the press."
          ],
          "traps": [
            "The first quiet days prove little. The attacker waited before, too."
          ],
          "tools": [
            { "app": "totalhunt", "recipe": "endpoint.network.by-indicator", "label": "Devices that contacted an address or domain", "use": ["domain", "ip"], "lookFor": "New connections to the known addresses." },
            { "app": "totalhunt", "recipe": "identity.signin.overview", "label": "A user's sign-ins", "use": ["user"], "lookFor": "New sign-ins of the stolen accounts." }
          ],
          "coverage": "All containment steps are done, and logs from all restored systems arrive since then",
          "answers": [
            { "id": "new", "label": "Yes, there is new activity", "go": "outcome:malicious", "finding": "New activity of the attacker appeared after containment.", "urgent": ["active"] },
            { "id": "account", "label": "No, but the stolen account that they came in with is not investigated yet", "go": "playbook:identity.suspicious-signin", "else": "outcome:malicious", "finding": "No new activity was seen, and the stolen account needs its own investigation." },
            { "id": "quiet", "label": "No new activity found", "go": "outcome:malicious", "finding": "No new activity of the attacker was found after containment.", "absence": true },
            { "id": "unknown", "label": "Can't tell", "go": "outcome:malicious", "gap": "Containment is not finished, or there was no check after it. The attacker may still have access." }
          ]
        }
      },
      "containment": {
        "preserve": [
          { "id": "photo-note", "text": "Take a picture of the screen with the note, and write down the time in UTC." },
          { "id": "image-hosts", "text": "Take memory and a disk image from the source and from a few typical hosts, before any restart or rebuild." },
          { "id": "export-logs", "text": "Export firewall, VPN, sign-in, and endpoint logs, before they are overwritten." },
          { "id": "keep-files", "text": "Keep some encrypted files and the program that did it.", "note": "Do not delete the only copy of encrypted data." }
        ],
        "contain": [
          { "id": "phone-lead", "text": "Call the incident lead.", "note": "Use the phone, not the mail or chat of the company." },
          { "id": "cut-hosts", "text": "Isolate all affected hosts together, and leave them powered on.", "note": "If many are hit, cut the network at the switch." },
          { "id": "cut-backups", "text": "Take the backup system off the network, and stop automatic jobs. Pause cloud synchronization." },
          { "id": "save-dc", "text": "With the incident lead: take at least one healthy domain controller off the network, so that a clean copy survives." },
          { "id": "cut-remote-access", "text": "Close VPN, remote access tools, and links to other sites, until the way in is known." },
          { "id": "disable-admins", "text": "Disable the accounts that the attacker used, and administrator accounts that are not needed now.", "note": "Keep a tested emergency account." },
          { "id": "power-down", "text": "Power down a device only if it cannot be disconnected in any other way.", "destroys": "Everything in memory is lost, including keys and running malware." }
        ]
      },
      "outcomes": {
        "malicious": {
          "needs": ["trigger", "ongoing", "real", "lead", "isolated", "core", "backups", "size", "source", "evidence", "variant", "theft", "entry", "accounts", "foothold", "restore", "after"],
          "actions": [
            { "id": "tell-authorities", "text": "Ask legal which authorities, customers, and partners have to be told, and by when." },
            { "id": "tell-police", "text": "Report it to the police and the national cyber security office.", "note": "They may know a decryption tool." },
            { "id": "rebuild-systems", "text": "Rebuild affected systems from trusted images, in the order of the business.", "destroys": "All evidence on the disk is lost. Save what you need first." },
            { "id": "reset-all", "text": "Reset the passwords in the order of the identity team: administrators, service accounts, then everyone." },
            { "id": "offline-backups", "text": "Ask for backups that no domain account can delete, and for regular restore tests." }
          ]
        },
        "benign": {
          "needs": ["trigger", "real", "planned"],
          "actions": [
            { "id": "announce-job", "text": "Ask the owner to announce such jobs, with host, account, and time." },
            { "id": "narrow-job", "text": "If it repeats, request an exception for this exact program, account, and host, with an end date.", "note": "Never for a whole server." }
          ]
        },
        "false-positive": {
          "needs": ["trigger", "ongoing", "real"],
          "actions": [
            { "id": "tune-threshold", "text": "Send the owner of the rule this event, and the program or threshold that matched wrongly." },
            { "id": "test-threshold", "text": "Ask for a test that the changed rule still catches mass encryption." }
          ]
        },
        "inconclusive": {
          "needs": ["trigger", "ongoing", "real", "lead", "isolated", "core", "backups", "history", "size", "source", "evidence", "theft"],
          "actions": [
            { "id": "stay-isolated", "text": "Keep the affected systems isolated until somebody can show what happened." },
            { "id": "ask-experts", "text": "Ask an outside response team to look at the evidence." },
            { "id": "watch-shares", "text": "Set up monitoring for mass file changes and deleted backups, with a date for the next look." }
          ]
        }
      }
    }
  ]
});
