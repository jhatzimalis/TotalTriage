// === JS: Playbook Engine ===
// Works on app.case and the playbook records. Nothing here touches the page.
const answerKey = (playbook, step) => `${playbook}/${step}`;
const playbookOf = id => app.playbooks.get(id)?.item;
// Where the answer to a step is kept. A step with "sameAs" asks what a step of another playbook asks, so both share one
// answer. That needs the other step in this copy, with the same answer IDs. Otherwise the step stands alone.
function stepRef(playbook, step) {
    const own = { playbook, step }, steps = playbookOf(playbook)?.steps;
    const ref = steps && Object.hasOwn(steps, step) && parseStepRef(steps[step].sameAs);
    const others = ref && playbookOf(ref.playbook)?.steps;
    if(!others || !Object.hasOwn(others, ref.step) || others[ref.step].sameAs) return own;
    const ids = s => s.answers.map(a => a.id).sort().join();
    return ids(steps[step]) === ids(others[ref.step]) ? ref : own;
}
function stepKey(playbook, step) { const ref = stepRef(playbook, step); return answerKey(ref.playbook, ref.step); }
const currentPlaybook = () => playbookOf(app.case.playbook);
const answerOf = (playbook, step) => app.case.answers.get(stepKey(playbook, step));
const field = id => app.case.fields.get(id) || '';
const now = () => new Date().toISOString();

// Where an answer leads, given the playbooks this copy has: { kind, id } plus missing, the ID of a playbook that is
// not here. A missing playbook without an "else" ends on the Conclude page, so it is never a dead end.
function resolveGo(answer) {
    const go = parseGo(answer.go);
    if(go.kind !== 'playbook' || app.playbooks.has(go.id)) return go;
    return { ...(answer.else ? parseGo(answer.else) : { kind: 'outcome', id: '' }), missing: go.id };
}

// The answer record joined with its text, or null when the step is not answered.
function readAnswer(playbook, step) {
    const given = answerOf(playbook.id, step);
    const answer = given && playbook.steps[step]?.answers.find(a => a.id === given.answer);
    return answer ? { given, answer } : null;
}
// none, gap (Can't tell, or nothing found without confirmed coverage), or done.
function stepState(playbook, step) {
    const found = readAnswer(playbook, step);
    if(!found) return 'none';
    return found.answer.id === 'unknown' || (found.answer.absence && !found.given.covered) ? 'gap' : 'done';
}

// The steps the answers lead through, up to the first open one. open is that step, or '' when the path has ended.
function pathOf(playbook) {
    const steps = [];
    let id = playbook.start;
    while(!steps.includes(id)) {
        steps.push(id);
        const found = readAnswer(playbook, id);
        if(!found) return { steps, open: id, end: null };
        const go = resolveGo(found.answer);
        if(go.kind !== 'step') return { steps, open: '', end: go };
        id = go.id;
    }
    // The answers go round in a circle. The user decides where to continue.
    return { steps, open: '', end: null };
}
// Open steps that can still come up on the current path.
function stepsLeft(playbook) {
    const { open } = pathOf(playbook);
    if(!open) return [];
    const reach = new Set([open]);
    reach.forEach(id => {
        const found = readAnswer(playbook, id);
        const targets = found ? [resolveGo(found.answer)].filter(g => g.kind === 'step').map(g => g.id) : stepTargets(playbook.steps[id]);
        targets.forEach(t => reach.add(t));
    });
    return Object.keys(playbook.steps).filter(id => reach.has(id) && !readAnswer(playbook, id));
}

// --- Changing the case ---
function openPlaybook(id) {
    const c = app.case, playbook = playbookOf(id);
    if(!playbook) return false;
    c.playbook = id;
    // A playbook that was opened and left without an answer is not part of the case.
    c.trail = c.trail.filter(x => x === id || [...c.answers.values()].some(a => a.playbook === x));
    if(!c.trail.includes(id)) c.trail.push(id);
    c.step = pathOf(playbook).open || playbook.start;
    app.dirty = true;
    return true;
}

// Sets or changes an answer. Work done on other steps stays, also when the path no longer leads there. Returns the
// urgent signs that are new, so the page can interrupt.
function setAnswer(step, answerId) {
    const c = app.case, playbook = currentPlaybook();
    const answer = playbook?.steps[step]?.answers.find(a => a.id === answerId);
    if(!answer) return [];
    const before = activeSigns();
    const old = answerOf(playbook.id, step);
    const basis = old && old.basis !== 'assumed' && !answer.assumption ? old.basis : answer.assumption ? 'assumed' : 'seen';
    c.answers.set(stepKey(playbook.id, step), { ...stepRef(playbook.id, step), answer: answerId, basis, evidence: old?.evidence || '', covered: old?.covered || false, at: now() });
    // A new answer is newer information than a sign switched off by hand.
    if(old?.answer !== answerId) (answer.urgent || []).forEach(s => c.signs.delete(s));
    app.dirty = true;
    return activeSigns().filter(s => !before.includes(s));
}
function changeAnswer(step, patch) {
    const old = answerOf(app.case.playbook, step);
    if(!old) return;
    Object.assign(old, patch);
    app.dirty = true;
}
function clearAnswer(step) {
    app.case.answers.delete(stepKey(app.case.playbook, step));
    app.dirty = true;
}
function setField(id, text) {
    if(!Object.hasOwn(FIELDS, id)) return;
    if(text) app.case.fields.set(id, text); else app.case.fields.delete(id);
    app.dirty = true;
}
// Switches a section of the record off, or adds a note to it, for this case only.
function setSection(key, patch) {
    const next = { off: false, note: '', ...app.case.sections.get(key), ...patch };
    if(next.off || next.note) app.case.sections.set(key, next); else app.case.sections.delete(key);
    app.dirty = true;
}
function setOutcome(id) {
    if(id !== '' && !Object.hasOwn(OUTCOMES, id)) return;
    app.case.outcome = id;
    app.dirty = true;
}

// --- Urgent signs and containment ---
// A sign is on when an answer raised it or the user ticked it. The user's own choice wins.
function activeSigns() {
    const raised = new Set();
    app.case.answers.forEach(given => {
        const playbook = playbookOf(given.playbook);
        const found = playbook && readAnswer(playbook, given.step);
        (found?.answer.urgent || []).forEach(s => raised.add(s));
    });
    return Object.keys(SIGNS).filter(s => app.case.signs.has(s) ? app.case.signs.get(s) : raised.has(s));
}
function setSign(id, on) {
    if(!Object.hasOwn(SIGNS, id)) return;
    app.case.signs.set(id, on);
    app.dirty = true;
}
// Preserve first, then contain. While damage is ongoing, containing comes first.
function containmentPlan() {
    const owner = [currentPlaybook(), playbookOf(START_PLAYBOOK)].find(p => p?.containment);
    if(!owner) return { first: '', groups: [] };
    const damage = activeSigns().some(s => s === 'active' || s === 'ransomware');
    const groups = [{ id: 'preserve', title: 'Preserve evidence', actions: owner.containment.preserve }, { id: 'contain', title: 'Contain', actions: owner.containment.contain }];
    if(damage) groups.reverse();
    return { first: groups[0].id, groups: groups.map(g => ({ ...g, actions: g.actions.map(a => ({ ...a, key: answerKey(owner.id, a.id) })) })) };
}
// The actions suggested for an outcome.
function outcomeActions(outcome) {
    const playbook = currentPlaybook();
    return (playbook?.outcomes[outcome]?.actions || []).map(a => ({ ...a, key: answerKey(playbook.id, a.id) }));
}
function setAction(key, status) {
    if(Object.hasOwn(ACTION_STATUS, status)) app.case.actions.set(key, { status, at: now() });
    else app.case.actions.delete(key);
    app.dirty = true;
}
// An action that destroys evidence says so, also when a custom playbook or the user did not mark it.
const DESTROYING = /^(?:[^:]{1,40}: *)?(?:re-?imag|re-?build|re-?install|re-?boot|re-?start|power(?:ed)? ?(?:off|down)|shut ?down|turn(?:ed)? off|format|wip(?:e|ing)|delet|purg|clear|remov(?:e|ed|ing) (?:the )?(?:mail|message|email|file))/i;
const destroysEvidence = action => action.destroys || (DESTROYING.test(action.text) ? 'This can destroy evidence. Save what you need first.' : '');
// The text behind a saved 'playbook/action' key, or null.
function findAction(key) {
    const [id, action] = [key.slice(0, key.lastIndexOf('/')), key.slice(key.lastIndexOf('/') + 1)];
    const p = playbookOf(id);
    if(!p) return null;
    return [...(p.containment?.preserve || []), ...(p.containment?.contain || []), ...Object.values(p.outcomes).flatMap(o => o.actions)].find(a => a.id === action) || null;
}

// --- What a conclusion rests on ---
// The checks an outcome needs. A branch replaces the list while its step is on the path: a blocked attempt has no
// session to investigate, and must not be reported as if checks of one were skipped.
function outcomeNeeds(playbook, outcome) {
    const { needs, branches = [] } = playbook.outcomes[outcome], { steps } = pathOf(playbook);
    return branches.find(b => steps.includes(b.step))?.needs || needs;
}
// Those checks in the current playbook, each with its state.
function neededChecks(outcome) {
    const playbook = currentPlaybook();
    return (playbook && Object.hasOwn(playbook.outcomes, outcome) ? outcomeNeeds(playbook, outcome) : []).map(id => ({ id, title: playbook.steps[id].title, state: stepState(playbook, id) }));
}
// The texts an outcome should have before it is closed.
const emptyFields = outcome => ['reasoning', ...(OUTCOMES[outcome]?.fields || [])].filter(id => !field(id).trim());

// Every answer in the case, in the order of the playbooks and their steps, also those off the current path.
function allAnswers() {
    const c = app.case;
    const ids = [...new Set([...c.trail, ...[...c.answers.values()].map(a => a.playbook)])];
    const listed = new Set(); // an answer that two playbooks share is listed once, with the text of the first
    return ids.flatMap(id => {
        const playbook = playbookOf(id);
        const mine = [...c.answers.values()].filter(a => a.playbook === id);
        if(!playbook) return mine.map(given => ({ given, missing: true }));
        return Object.keys(playbook.steps).map(step => ({ step: playbook.steps[step], ...readAnswer(playbook, step) })).filter(x => x.given && !listed.has(x.given) && listed.add(x.given));
    });
}

// Everything the record must admit: gaps, unconfirmed searches, skipped checks, and texts that are not there.
function caseGaps() {
    const c = app.case, gaps = [];
    allAnswers().forEach(({ given, step, answer, missing }) => {
        if(missing) return;
        const note = given.evidence.trim();
        if(answer.id === 'unknown') gaps.push({ kind: 'gap', label: step.title, text: answer.gap, note });
        else if(answer.absence && !given.covered) gaps.push({ kind: 'coverage', label: step.title, text: `Nothing was found, but it is not confirmed that the search could have found it. To confirm: ${lowerFirst(step.coverage)}.`, note });
    });
    if(!c.outcome) return gaps;
    neededChecks(c.outcome).filter(x => x.state === 'none').forEach(x => gaps.push({ kind: 'skipped', label: `Skipped: ${x.title}`, text: currentPlaybook().steps[x.id].ask }));
    if(!['yes', 'found'].includes(c.tested) || !field('opposite').trim()) gaps.push({ kind: 'skipped', label: 'Skipped: test of the opposite', text: 'It was not checked what would be visible if this conclusion were wrong.' });
    if(!c.confidence) gaps.push({ kind: 'text', label: 'Not written down', text: 'Confidence' });
    emptyFields(c.outcome).forEach(id => gaps.push({ kind: 'text', label: 'Not written down', text: FIELDS[id].label }));
    if(c.outcome === 'malicious') {
        const open = containmentPlan().groups.flatMap(g => g.actions).filter(a => !c.actions.has(a.key)).length;
        if(open) gaps.push({ kind: 'containment', label: 'Containment', text: `${open} of the suggested evidence and containment steps ${open === 1 ? 'has' : 'have'} no decision recorded.` });
    }
    return gaps;
}
const lowerFirst = s => /^[A-Z][a-z ]/.test(s) ? s[0].toLowerCase() + s.slice(1) : s;
