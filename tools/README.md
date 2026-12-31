# TotalTriage dev tools

Dev-only checks for the app. No Node, no installs: headless Edge only. Chromium only; check Firefox and Safari by hand.

Both pages run from disk only, because they change the app's localStorage. Every run gets a fresh profile in the temp folder. Run the commands in Git Bash, from the repo folder. Start with these variables:

```
EDGE="C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"; ROOT="$(cygpath -m "$PWD")"; TMPDIR_W="$(cygpath -m "$TEMP")"
```

## Selftest

Runs the tests in six parts at the same time. Use fewer on a computer with less than 8 cores:

```
for i in 1 2 3 4 5 6; do "$EDGE" --headless=new --disable-gpu --no-first-run --disable-popup-blocking --allow-file-access-from-files --user-data-dir="$TMPDIR_W/tt-run-$RANDOM-$i" --virtual-time-budget=60000 --dump-dom "file:///$ROOT/tools/selftest.html?part=$i/6" 2>/dev/null | sed '/<iframe id="app"/,$d' | sed -n '/<pre id="out">/,$p' & done; wait
```

Each part prints `RESULT: PASS n / FAIL m`, then one line per failure. All six must appear. `DID NOT FINISH` means the time budget is too low, or a test waits for something headless Edge never does. Without `?part=`, one run does all tests.

- The playbook tests run over every file in `data/`, so a new playbook is covered as soon as `index.html` loads it.
- `--disable-popup-blocking` is for the handoff tests, which open a real window.
- Three tests use `../TotalOSINT/` (the `SHARED` blocks), `../ECOSYSTEM.md` (recipe and playbook IDs), and `../TotalHunt/` (it takes a packet at the right recipe). They pass without checking when those are not there.
- The Markdown tests read the export back with a small CommonMark reader in the test page. They don't use the renderer of a ticket system.
- `SECURITY_RULES` in the test page lists each security rule with the test that covers it. A test fails if one of them is missing.
- One test adds the JSON examples of `README.md`, and of `../_local/notes/ADDING-CONTENT.md` when it is there.
- `?records=markdown` (or `text`) prints the case record of one full walk to each outcome. Add `&escalate=1` for the escalation.
- `?templates=markdown` (or `text`) prints the example case with each built-in template, and then escalated.
- `?prompt=analyze` (or `results`, `challenge`, `report`) prints the AI prompt for the example case.
- `?example=1` prints the example case as questions and answers, then its record.

## Screenshots

```
"$EDGE" --headless=new --disable-gpu --no-first-run --allow-file-access-from-files --user-data-dir="$TMPDIR_W/tt-shot-$RANDOM" --window-size=600,900 --virtual-time-budget=4000 --screenshot="$ROOT/tools/baseline/<name>.png" "file:///$ROOT/tools/shot.html?w=390&theme=dark&state=step"
```

- `w`: app width. `--window-size` must be at least as wide, and at least 600.
- `h`: app height, 900 by default.
- `theme`: `dark` or `light`. `accent`: an accent color, such as `teal`.
- `state`: `start`, `intake`, `example` (the example case at one step), `step`, `absence` (nothing found, coverage open), `urgent`, `checklist`, `conclude`, `record`, `case` and `path` (the panes on a narrow screen), `settings`, `warning`, or `guide`.
- `state=sections`: the record with its section switches, a note, and edited text. `state=template`: the template editor, and with `id=escalation` the escalation template.
- `state=ai`: the AI page with an answer. `state=packet`: values from another app. `state=sent`: a tool step, and a handoff without an answer.
- `state=tour&stop=3`: a stop of the tour, from 1.
- `state=playbook&id=email.phishing&step=sender`: one step of any playbook.
- `escalate=1` and `format=text`: for `state=record`.
- `teach=0`: with the explanations hidden, for the checklist and the steps.
- `to`: a CSS selector to scroll to.

`baseline/` is git-ignored.

## Keyboard and screen reader

`keyboard-checklist.md` is a manual walkthrough. It marks which items the selftest covers.

## Release

1. Run the selftest, and look at the screenshots. Put the date and version into `CHANGELOG.md` and `sitemap.xml`.
2. Commit, push, and tag.
3. Build the ZIP from the tag, and publish its SHA-256 in the release notes. Run in PowerShell:

```
git -c core.autocrlf=false archive --format=zip --prefix=TotalTriage/ -o ../TotalTriage-1.0.0.zip v1.0.0
(Get-FileHash ../TotalTriage-1.0.0.zip -Algorithm SHA256).Hash.ToLower()
```

`core.autocrlf=false` keeps the files as they are in the repository. Attach that ZIP to the release: GitHub's own "Source code" ZIP has another hash, which can change.
