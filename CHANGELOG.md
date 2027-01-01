# Changelog

## Unreleased

### Changed
- README: TotalOSINT 2.1 receives the values sent from here, so they no longer need to be copied. No change to the app.

## 1.0.0 - 2026-12-31

First release.

### Added
- Seven playbooks in three levels: any alert, suspicious sign-in, phishing, payment fraud (BEC), malware, suspicious process, and ransomware. Each lists the pages it was checked against, from Canadian and US agencies and vendors.
- Alert page that finds indicators in pasted text and suggests a playbook, with the reason.
- "Can't tell" on every question, recorded as a gap. "Nothing found" counts only once the search is confirmed.
- Urgent panel with evidence to save and containment, from any step.
- Checklist with answers and evidence on one page, also for printing.
- Case record in Markdown or plain text, with a template for each outcome, an escalation on top, and a template editor.
- Case files to save and open. They are not encrypted.
- AI page that builds a prompt with labels instead of names. The app contacts no AI service.
- Custom playbooks and report templates, backup and restore.
- Handoff with TotalHunt and TotalOSINT, and links to a playbook. TotalOSINT cannot receive yet, so values are copied there.
- Example case with a short tour, keyboard shortcuts, dark and light themes, six accent colors.

### Security
- A Content Security Policy makes the browser block all requests from the page.
- The case stays in memory. Nothing from it is saved in the browser or put into an address.
- Text from logs cannot become a link, image, or HTML in the record. Indicators are defanged, and passwords, tokens, and keys are left out where they are recognized.
