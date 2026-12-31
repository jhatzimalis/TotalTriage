# 🧭 TotalTriage

**From "an alert fired" to a conclusion you can defend, one question at a time.**

TotalTriage is a client-side guide for SOC analysts, incident responders, and DFIR teams. A new analyst always knows the next step and why it matters. A senior one can jump anywhere, and use it as a checklist. Both end with a case record that was written along the way.

Built with OpSec in mind: **no backend, no network calls, no case data saved in the browser, no build step.**

[![Live Demo](https://img.shields.io/badge/demo-Live%20on%20GitHub%20Pages-brightgreen?style=for-the-badge&logo=github)](https://jhatzimalis.github.io/TotalTriage/)
[![License](https://img.shields.io/badge/license-Elastic--2.0-blue.svg)](LICENSE)
![Security](https://img.shields.io/badge/Security-Client%20Side%20Only-green.svg)
![Deployment](https://img.shields.io/badge/Deployment-Static%20Files-orange.svg)

> **Guidance, not a replacement for your procedures.** The playbooks are general. Your organization's own procedures, legal duties, and incident lead come first.

## ✨ Features

* **🧭 Seven playbooks:** any alert, suspicious sign-in, phishing, payment fraud (BEC), malware, suspicious process, and ransomware. Each has three levels: triage, investigate, and deep dive.
* **🤷 "Can't tell" is always an answer:** It records what was missing and moves on. "Nothing found" counts only once you confirm that the search could have found it.
* **🚨 Urgent things interrupt:** An active attacker, ransomware, a privileged account, or sensitive data opens containment at once, with evidence to save first and steps that destroy evidence marked.
* **⚖️ Conclusions you can defend:** Each outcome lists the checks it rests on, and asks what you would see if you were wrong. You can close without them, and the record says so.
* **📋 Checklist view:** The whole playbook on one page. Answer, add evidence, or print it.
* **📄 Case record:** Markdown or plain text, defanged by default, with a template for each outcome and an escalation on top when someone else must act. Edit the templates, or the text itself.
* **🤖 AI handoff, if your organization allows it:** Builds a prompt with labels instead of names and addresses. TotalTriage never contacts an AI service, and the verdict stays yours.
* **🍁 Guidance from Canada and the US:** Cyber Centre, RCMP, Canadian Anti-Fraud Centre, CISA, NIST, MITRE ATT&CK, and vendor pages. The checklist of each playbook lists its sources.
* **🔗 Works with its siblings:** Steps open the right query in [TotalHunt](https://jhatzimalis.github.io/TotalHunt/), and indicators go to [TotalOSINT](https://jhatzimalis.github.io/TotalOSINT/). Neither is required.
* **⌨️ Keyboard & Screen Readers:** Every control works from the keyboard and has a name. Dark and light themes, six accent colors, usable on a phone.

## 🚀 Usage

1. **I have an alert:** paste it. Indicators are found for you, and a playbook is suggested with the reason. Or pick one from the list.
2. **Answer the question**, and write what you saw and where.
3. **Follow the path**, or jump with it. Changing an answer keeps the work you did.
4. **Conclude:** choose the outcome, test the opposite, and set the confidence.
5. **Copy the record** into your ticket. **Save** writes the case to a file, so you can continue later.

**Try the example** on the start page opens a finished case with a short tour.

### Keyboard Shortcuts

| Keys | Action |
| :--- | :--- |
| `1` to `9` | Choose an answer |
| `Ctrl+Enter` (`⌘+Enter` on a Mac) | Go on to the next step |
| `Enter` in the timeline or an action | Add it |
| `Esc` | Close the open window |

### Links and handoff

A link can name a playbook: `index.html#pb=email.phishing`. Links never carry values.

A step that opens TotalHunt sends the entities it asks for, and shows them before. Values that come from a sibling app are listed first, and nothing is added until you choose **Use**. If the other app doesn't answer, **Copy instead** puts the values on the clipboard. TotalOSINT can't receive a handoff yet, so use **Copy instead** there.

## 📦 Running TotalTriage

### Option 1: Live Web App (GitHub Pages)
[jhatzimalis.github.io/TotalTriage](https://jhatzimalis.github.io/TotalTriage/)

### Option 2: Local / Air-Gapped (Recommended)
1. Download the release ZIP, or **Code > Download ZIP**.
2. **Extract the ZIP first.** Opening `index.html` inside the ZIP viewer leaves out the other files, so the app doesn't work.
3. Open `index.html` in a modern browser.

Keep `index.html` next to `css/`, `js/`, and `data/`.

To open one app from another on disk, put the folders side by side and name them `TotalOSINT`, `TotalHunt`, and `TotalTriage`. GitHub's own ZIPs add a suffix such as `-main`, so rename them or set the address in Settings. Copy and paste always works.

Tested in Microsoft Edge (Chromium) from disk. Firefox and Safari have not been tested.

## 🗂️ Project Structure

```
index.html                Page layout. Loads everything below.
css/                      base, layout, dialogs, responsive
js/                       One file per area: engine, record, templates, case file, handoff, AI, UI
data/playbook-*.js        Built-in playbooks, one per file
data/report-templates.js  Built-in report templates
data/example-case.js      The example, in the format of a saved case
data/defaults.js          What a new browser starts with
tools/                    Development checks (see tools/README.md)
```

If you change or add files: use relative paths (`./js/main.js`), lowercase file and folder names, and plain `<script>` tags (no `type="module"`, no `fetch()` of local files). Script order in `index.html` matters. A new data file also needs its name in `DATA_FILES` in `js/state.js`.

## 🛠️ Customization

### Report templates
**Record > Edit this template** changes the sections, their order, and their wording, with a preview. Built-in templates never change: yours is used instead, and **Reset to built-in** brings the old one back. As text, a template looks like this:

```json
{"customReportTemplates": [{
  "id": "custom.short-closure",
  "name": "Short closure",
  "sections": [
    {"text": "Closed as {{outcome}} on {{today}}."},
    {"part": "summary", "title": "Summary"},
    {"part": "gaps", "title": "Gaps and skipped checks"}
  ]
}]}
```

### Custom playbooks
Choose 🧩 **Copy as custom** next to a playbook on the start page, edit the text, then paste it in Settings and choose **Add items**. A small one:

```json
{"customPlaybooks": [{
  "id": "custom.lost-device",
  "title": "Lost or stolen device",
  "match": {"words": ["lost laptop", "stolen phone"], "entities": ["host", "user"]},
  "start": "locked",
  "steps": {
    "locked": {
      "level": 1, "title": "Encrypted and locked?",
      "ask": "Was the device encrypted and locked?",
      "why": "Without encryption, whoever has the device can read its data.",
      "how": ["Look the device up in the device management tool."],
      "answers": [
        {"id": "yes", "label": "Yes, both", "go": "used", "finding": "The device was encrypted and locked."},
        {"id": "no", "label": "No", "go": "used", "finding": "The device was not protected.", "urgent": ["sensitive"]},
        {"id": "unknown", "label": "Can't tell", "go": "used", "gap": "The state of the device is not known."}
      ]
    },
    "used": {
      "level": 2, "title": "Used since?",
      "ask": "Was the device or its account used after it was lost?",
      "why": "Use after the loss means that someone got in.",
      "coverage": "The sign-in logs cover this user since the loss",
      "answers": [
        {"id": "yes", "label": "Yes", "go": "outcome:malicious", "finding": "The device was used after the loss."},
        {"id": "none", "label": "No use found", "go": "outcome:benign", "absence": true, "finding": "No use was found after the loss."},
        {"id": "unknown", "label": "Can't tell", "go": "outcome:inconclusive", "gap": "Use after the loss could not be checked."}
      ]
    }
  },
  "outcomes": {
    "malicious": {"needs": ["locked", "used"], "actions": [{"id": "wipe", "text": "Lock the device remotely.", "note": "Wipe it only when no evidence is needed."}]},
    "benign": {"needs": ["locked", "used"]},
    "false-positive": {"needs": ["used"]},
    "inconclusive": {"needs": ["used"]}
  }
}]}
```

| Part | Rule |
| :--- | :--- |
| `id` | `custom.` then lowercase letters, digits, dots, and hyphens, 64 characters at most |
| `go` | A step, `outcome:` and one of the four outcomes, or `playbook:` and an ID. `else` is where to go if that playbook is missing |
| `answers` | 2 to 12, and one must have the ID `unknown` with a `gap` |
| `absence` | "Nothing found". The step needs `coverage`: what to confirm before it counts |
| `urgent` | `active`, `ransomware`, `privileged`, or `sensitive`: opens containment |
| `needs` | The checks a conclusion rests on. All four outcomes need a list |
| `actions` | `text` goes into the record. `note` is advice for the page only. `destroys` says what evidence it destroys |
| `tools` | `{"app": "totalhunt", "recipe": "identity.signin.overview", "use": ["user"], "lookFor": "..."}` |

A playbook is refused if a step can't be reached, a `go` leads nowhere, or a path never ends. The message names the step and the field. Custom playbooks are marked **Custom**, and nobody has checked them.

### Data files and backups
Built-in content, custom items, and backups share one format:

```
{"app": "totaltriage", "schemaVersion": 1, "customPlaybooks": [], "customReportTemplates": [], "favorites": [], "settings": {}, "suite": {}}
```

A data file is the same JSON inside one call. Between the parentheses is strict JSON (double quotes, no comments, no trailing commas):

```js
totaltriageData('defaults', {
  "schemaVersion": 1,
  "customPlaybooks": []
});
```

| You want to | Do this |
|---|---|
| Back up | **Settings > Generate Backup**, and save the text |
| Restore | Paste it and choose **Restore** (replaces what the text holds) |
| Add items without replacing yours | Paste them and choose **Add items** |
| Give everyone who uses your copy the same playbooks and templates | Replace the `{ ... }` in `data/defaults.js` with your backup. A new release overwrites that file, so keep your own |

`suite` holds the theme, accent, and defang settings, which the sibling apps share. Restore also accepts a whole data file as text, and never runs it. A data file that you copy into the folder **is** run, so only use one you trust.

A **case file** (from **Save**) is separate: `{"app": "totaltriage", "schemaVersion": 1, "case": {}}`. It holds case data and no playbooks, and a backup holds playbooks and no case data.

## 🔒 Security & Privacy

* **The case stays in memory.** Alerts, entities, notes, and answers are never written to browser storage or a URL. They leave the tab when you copy, print, save, or send them.
* **Saved in the browser:** custom playbooks, report templates, favorites, and settings. Don't put case data in them. **Reset Site** deletes TotalTriage's data.
* **Safe exports:** text from logs can't turn into links, images, or HTML in a ticket. Indicators are defanged unless you turn that off.
* **Secrets:** passwords, tokens, and keys are flagged where you type them, and left out of records and AI prompts. This is a best effort, so read a record before you share it.
* **AI prompts:** replacing names can miss some. Read the preview, and use only a tool your organization approved.
* **No requests:** a Content Security Policy blocks them. No analytics, cookies, external fonts, or API calls. Links open only when you click them.
* **Not encrypted:** case files and backups are plain text, and clipboard history or sync can keep what you copy.
* **What it can't protect against:** a malicious browser extension, a compromised computer, another page on the same web address, or a compromised GitHub account. From disk, Chrome and Edge let every local HTML file read the same storage.
* **Organizations:** run a reviewed, downloaded copy. Each release publishes the SHA-256 of its ZIP.

## 📄 License

TotalTriage is source-available under the [Elastic License 2.0](LICENSE) (ELv2). In plain English:

* **You may** use it for free, for personal use and inside your company, and you may change it and share copies.
* **You may not** offer it to third parties as a hosted or managed service, or remove the license and copyright notices.
* If you share a copy, include the license. If you changed it, say so clearly.

This summary is not the license. The [LICENSE](LICENSE) file is what counts.

See the [changelog](CHANGELOG.md) for what changed in each version.

---

*Disclaimer: TotalTriage gives general guidance. It does not replace your organization's procedures, legal advice, or your own judgment, and you are responsible for the decisions you make with it. Product names belong to their owners. TotalTriage is not affiliated with them, or with the agencies whose guidance it cites.*
