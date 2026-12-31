// === JS: Case File ===
// { "app": "totaltriage", "schemaVersion": 1, "case": {} }. It holds IDs and the user's own text, never playbooks,
// templates, or settings. A file that is opened is hostile until it went through cleanCase.
function makeCaseFile() {
    const c = app.case;
    return { app: 'totaltriage', schemaVersion: SCHEMA_VERSION, case: {
        started: c.started, playbook: c.playbook, trail: c.trail, step: c.step,
        answers: [...c.answers.values()], fields: Object.fromEntries(c.fields),
        entities: [...c.entities.values()], timeline: c.timeline,
        actions: [...c.actions].map(([key, a]) => ({ playbook: key.slice(0, key.lastIndexOf('/')), id: key.slice(key.lastIndexOf('/') + 1), ...a })),
        ownActions: c.ownActions, signs: Object.fromEntries(c.signs),
        outcome: c.outcome, confidence: c.confidence, tested: c.tested, template: c.template, escalate: c.escalate,
        aiStatements: c.aiStatements,
        recordSections: [...c.sections].map(([key, s]) => ({ key, ...s }))
    } };
}

// Returns { case, notes }: a clean case, and one message for each kind of thing that was skipped. Throws an Error if
// the text is not a case file.
function parseCaseFile(text) {
    const fail = msg => { throw new Error(`The case was not opened: ${msg}`); };
    if(text.length > LIMITS.caseFile) fail('the file is too large (limit 5 MB)');
    let j;
    try { j = JSON.parse(text); } catch(e) { fail('it is not valid JSON'); }
    if(!isObject(j)) fail('it is not a case file');
    if(j.app !== 'totaltriage') fail('it was not saved by TotalTriage');
    if(j.case === undefined) fail('this is a backup. Use Settings > Restore');
    if(!Number.isInteger(j.schemaVersion) || j.schemaVersion < 1) fail('the schema version is not valid');
    if(j.schemaVersion > SCHEMA_VERSION) fail('it was saved by a newer version of TotalTriage');
    if(!isObject(j.case)) fail('the case is not valid');
    return cleanCase(j.case);
}

function cleanCase(raw) {
    const c = newCase(), skipped = new Map(), missing = new Set();
    const skip = what => skipped.set(what, (skipped.get(what) || 0) + 1);
    const pick = (v, allowed, what) => { if(v === undefined || v === '') return ''; if(typeof v === 'string' && Object.hasOwn(allowed, v)) return v; skip(what); return ''; };
    const text = (v, max, what) => { if(v === undefined || v === '') return ''; if(typeof v === 'string' && v.length <= max) return v.replace(/\r\n?/g, '\n'); skip(what); return ''; };
    const list = (v, what) => { if(v === undefined) return []; if(!Array.isArray(v)) { skip(what); return []; } if(v.length > LIMITS.rows) skip(`${what} over the limit of ${LIMITS.rows}`); return v.slice(0, LIMITS.rows).filter(x => isObject(x) || (skip(what), false)); };
    const time = v => isTime(v) ? v : now();

    if(isTime(raw.started)) c.started = raw.started;
    if(Array.isArray(raw.trail)) c.trail = [...new Set(raw.trail.filter(isPlaybookId))].slice(0, 50);
    if(isPlaybookId(raw.playbook)) c.playbook = raw.playbook;
    else if(raw.playbook) skip('playbook ID');
    if(c.playbook && !c.trail.includes(c.playbook)) c.trail.push(c.playbook);
    c.trail.filter(id => !app.playbooks.has(id)).forEach(id => missing.add(id));

    list(raw.answers, 'answer').forEach(a => {
        if(!isPlaybookId(a.playbook) || !isKey(a.step) || !isKey(a.answer)) return skip('answer');
        const playbook = playbookOf(a.playbook);
        // Without the playbook the IDs cannot be checked. They are kept as they are until it is restored.
        if(!playbook) missing.add(a.playbook);
        else if(!Object.hasOwn(playbook.steps, a.step) || !playbook.steps[a.step].answers.some(x => x.id === a.answer)) return skip('answer to a step or choice this playbook does not have');
        const ref = stepRef(a.playbook, a.step), key = answerKey(ref.playbook, ref.step);
        if(c.answers.has(key)) return skip('repeated answer');
        c.answers.set(key, { ...ref, answer: a.answer, basis: pick(a.basis, BASIS, 'basis') || 'seen', evidence: text(a.evidence, LIMITS.long, 'evidence text'), covered: a.covered === true, at: time(a.at) });
    });
    if(raw.fields !== undefined && !isObject(raw.fields)) skip('field');
    Object.keys(isObject(raw.fields) ? raw.fields : {}).forEach(id => {
        if(!Object.hasOwn(FIELDS, id) || FIELDS[id].type === 'entities') return skip('field');
        const v = text(raw.fields[id], LIMITS[FIELDS[id].type] || LIMITS.line, 'field');
        if(!v) return;
        if(FIELDS[id].type === 'time' && !isTime(v)) return skip('time');
        c.fields.set(id, FIELDS[id].type === 'line' ? v.replace(/\n/g, ' ') : v);
    });
    list(raw.entities, 'entity').forEach(e => {
        const found = typeof e.type === 'string' && Object.hasOwn(ENTITY_TYPES, e.type) ? cleanEntity(e.type, e.value) : null;
        if(!found) return skip('entity');
        c.entities.set(`${found.type}\n${found.value}`, { ...found, verdict: VERDICTS.includes(e.verdict) ? e.verdict : 'Untriaged', role: pick(e.role, ROLES, 'role'), note: text(e.note, LIMITS.long, 'entity note') });
    });
    list(raw.timeline, 'timeline entry').forEach(x => {
        const t = text(x.text, LIMITS.long, 'timeline entry');
        if(!isTime(x.at) || !t) return skip('timeline entry');
        c.timeline.push({ at: x.at, text: t, recorded: time(x.recorded) });
    });
    list(raw.actions, 'action').forEach(a => {
        if(!isPlaybookId(a.playbook) || !isKey(a.id) || typeof a.status !== 'string' || !Object.hasOwn(ACTION_STATUS, a.status)) return skip('action');
        const key = answerKey(a.playbook, a.id);
        if(app.playbooks.has(a.playbook) && !findAction(key)) return skip('action');
        c.actions.set(key, { status: a.status, at: time(a.at) });
    });
    list(raw.ownActions, 'action').forEach(a => {
        const t = text(a.text, LIMITS.long, 'action');
        if(!t || !['done', 'todo'].includes(a.status)) return skip('action');
        c.ownActions.push({ text: t, status: a.status, at: time(a.at) });
    });
    Object.keys(isObject(raw.signs) ? raw.signs : {}).forEach(id => { if(Object.hasOwn(SIGNS, id) && typeof raw.signs[id] === 'boolean') c.signs.set(id, raw.signs[id]); else skip('urgent sign'); });
    c.outcome = pick(raw.outcome, OUTCOMES, 'outcome');
    c.confidence = pick(raw.confidence, CONFIDENCE, 'confidence');
    c.tested = pick(raw.tested, TESTED, 'check of the opposite');
    if(isTemplateId(raw.template)) { if(app.templates.has(raw.template) && !templateOf(raw.template).layer) c.template = raw.template; else skip('report template this copy does not have'); }
    c.escalate = raw.escalate === true;
    list(raw.aiStatements, 'AI statement').forEach(s => {
        const t = text(s.text, LIMITS.long, 'AI statement'), evidence = text(s.evidence, LIMITS.long, 'evidence text');
        if(!t) return skip('AI statement');
        // A statement counts as confirmed only with the evidence for it.
        c.aiStatements.push({ text: t, confirmed: s.confirmed === true && !!evidence.trim(), evidence, at: time(s.at) });
    });
    list(raw.recordSections, 'record section').forEach(s => {
        if(!isSectionKey(s.key) || c.sections.has(s.key)) return skip('record section');
        const off = s.off === true, note = text(s.note, LIMITS.long, 'section note');
        if(off || note) c.sections.set(s.key, { off, note });
    });

    const playbook = playbookOf(c.playbook);
    if(playbook) c.step = typeof raw.step === 'string' && Object.hasOwn(playbook.steps, raw.step) ? raw.step : pathOfCase(c, playbook);
    else c.step = isKey(raw.step) ? raw.step : '';
    const notes = [...skipped].map(([what, n]) => `Skipped: ${n} × ${what}`);
    missing.forEach(id => notes.unshift(`This case uses the playbook "${id}", which this copy does not have. Its answers are kept. Restore it in Settings to continue.`));
    return { case: c, notes };
}
// The first open step of a case that is not the open one yet.
const pathOfCase = (c, playbook) => withCase(c, () => pathOf(playbook).open || playbook.start);

// A download. The name says nothing about the case.
function downloadText(text, name, type) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = h('a', { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
}
const fileStamp = () => new Date().toISOString().slice(0, 16).replace(/[T:]/g, '-');
function saveCase() {
    downloadText(JSON.stringify(makeCaseFile(), null, 2), `totaltriage-case-${fileStamp()}.json`, 'application/json');
    app.dirty = false;
    renderCaseState();
    showToast(`Case saved to your downloads. The file is not encrypted.${app.edited ? ' Your edits to the record text are not in it: copy or download the record.' : ''}`, 'success');
}

// The choices for one export, and edits to its text, end with the case.
function resetExports() {
    app.exports = { format: '', defang: null, redact: true };
    app.edited = null;
    app.ai = newAi(app.ai);
    openNotes.clear();
    clearHandoffNote();
    endTour();
}
// Edits to the record text count until they were copied or downloaded.
const hasUnsaved = () => app.dirty || !!(app.edited && !app.edited.out);
// Runs next at once, or after a confirmation if the open case has changes that are not saved.
function whenSafe(message, next) {
    if(!hasUnsaved()) return next();
    showWarningModal(`${message}\n\n${app.dirty ? 'Changes since the last save will be lost.' : 'Your edits to the record text will be lost.'}`, next);
}
function openCaseText(text) {
    let res;
    try { res = parseCaseFile(text); } catch(e) { return showToast(e.message, 'error'); }
    app.case = res.case;
    app.intakeSkip.clear();
    app.dirty = false;
    resetExports();
    app.urgentOpen = activeSigns().length > 0;
    setView(res.case.playbook ? 'step' : 'start');
    if(res.notes.length) showNotice('Case opened, with notes', res.notes);
    else showToast('Case opened.', 'success');
}
// The example goes through the same checks as a file. Its data is invented.
function openExample() {
    openCaseText(JSON.stringify(dataFiles['example-case'] ?? null));
    toggleUrgent(false);
    byId('view-title')?.focus({ preventScroll: true });
}
function pickCaseFile() { byId('case-file').click(); }
async function readCaseFile(input) {
    const file = input.files[0];
    input.value = '';
    if(!file) return;
    if(file.size > LIMITS.caseFile) return showToast('The case was not opened: the file is too large (limit 5 MB)', 'error');
    const text = await file.text();
    whenSafe('Open this case and close the current one?', () => openCaseText(text));
}
function startNewCase(playbook = '') {
    app.case = newCase();
    app.dirty = false;
    app.urgentOpen = false;
    resetExports();
    app.intakeSkip.clear();
    if(playbook) openPlaybook(playbook);
    app.dirty = false;
    setView(playbook ? 'step' : 'start');
}
