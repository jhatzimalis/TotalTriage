// === JS: UI Rendering ===
// === SHARED: openExternal, mayHoldSecret (TotalOSINT b804b65) ===
// Without noopener, the opened site could send this tab to a fake copy of the app.
function openExternal(url) { window.open(url, '_blank', 'noopener,noreferrer'); }
// A URL whose query, fragment or user part may hold a token or password.
function mayHoldSecret(val) {
    try { const u = new URL(val); return !!(u.username || u.password || u.search || u.hash.includes('=')); } catch(e) { return false; }
}
// === END SHARED ===

// === SHARED: writeClipboard, showToast (TotalOSINT b804b65) ===
// Resolves to true if the text was copied. The fallback covers http pages and denied permission.
async function writeClipboard(txt) {
    try { await navigator.clipboard.writeText(txt); return true; } catch(e) {}
    const focused = document.activeElement;
    const ta = document.createElement('textarea');
    ta.value = txt;
    ta.readOnly = true;
    ta.style.cssText = 'position:fixed; top:0; left:-9999px;';
    document.body.appendChild(ta);
    ta.select();
    let copied = false;
    try { copied = document.execCommand('copy'); } catch(e) {}
    ta.remove();
    if(focused) focused.focus({ preventScroll: true });
    return copied;
}

function showToast(msg, type) {
    const container = document.getElementById('toast-container');
    const t = document.createElement('div');
    t.className = `toast ${type}`;
    t.innerHTML = `<span aria-hidden="true">${type==='success'?'✅':type==='warning'?'⚠️':'❌'}</span> <span>${escapeHTML(msg)}</span>`;
    container.appendChild(t);
    
    requestAnimationFrame(() => {
        requestAnimationFrame(() => { t.classList.add('visible'); });
    });
    
    setTimeout(() => {
        t.classList.remove('visible');
        setTimeout(() => t.remove(), 300);
    }, 3000);
}

// === END SHARED ===

// === JS: DOM Helper ===
// Builds elements with textContent, so no data is ever read as markup.
function h(tag, attrs = {}, ...children) {
    const el = document.createElement(tag);
    Object.entries(attrs).forEach(([k, v]) => {
        if(v === false || v === undefined || v === null) return;
        if(k.startsWith('on')) el.addEventListener(k.slice(2), v);
        else if(k === 'checked' || k === 'value') el[k] = v;
        else el.setAttribute(k, v === true ? '' : v);
    });
    el.append(...children.filter(c => c !== false && c !== null && c !== undefined));
    return el;
}
const byId = id => document.getElementById(id);
// Fields that can hold case data: no spell checker, form restore, or writing assistant.
const PRIVATE_FIELD = { spellcheck: 'false', autocomplete: 'off', autocorrect: 'off', autocapitalize: 'off', 'data-gramm': 'false' };

// For screen readers: changes that are only visible otherwise. The region stays on the page, so it is read out.
const announce = text => { byId('announce').textContent = text; };
const isNarrow = () => window.matchMedia('(max-width: 900px)').matches;

// Keeps the focus where it was when a list is rebuilt. Controls carry a data-key.
function keepFocus(container, build) {
    const key = container.contains(document.activeElement) ? document.activeElement.dataset.key : null;
    build();
    if(key) focusKey(container, key);
}
function focusKey(container, key) {
    const el = [...container.querySelectorAll('[data-key]')].find(x => x.dataset.key === key);
    if(el) el.focus({ preventScroll: true });
    return !!el;
}
// Text of the case as the page shows it.
const displayText = s => showCodes(app.suite.defang ? defangText(s) : s);
const button = (text, onclick, attrs = {}) => h('button', { class: 'chip-btn', onclick, ...attrs }, text);
const bigButton = (icon, text, onclick, attrs = {}) => h('button', { class: 'btn-fancy', onclick, ...attrs }, h('span', { class: 'btn-fancy-icon', 'aria-hidden': 'true' }, icon), h('span', { class: 'btn-fancy-text' }, text));
const bullets = items => h('ul', {}, ...items.map(x => h('li', {}, x)));
function choices(value, options, onchange, attrs) {
    const select = h('select', { class: 'form-select', onchange: e => onchange(e.target.value), ...attrs }, ...Object.entries(options).map(([v, label]) => h('option', { value: v }, label)));
    select.value = value;
    return select;
}

// === JS: Case Fields ===
// Alerts are recorded in UTC, and the clock on the wall usually is not.
function clockHint(offset = -new Date().getTimezoneOffset()) {
    if(!offset) return '';
    const n = Math.abs(offset), minutes = n % 60;
    return `Your computer is on UTC${offset < 0 ? '\u2212' : '+'}${Math.floor(n / 60)}${minutes ? `:${String(minutes).padStart(2, '0')}` : ''} now. Enter UTC, not local time.`;
}
// One field of the case. It writes to app.case while the user types, so a redraw loses nothing.
function fieldControl(id) {
    const { label, type } = FIELDS[id], hint = [FIELDS[id].hint, type === 'time' && clockHint()].filter(Boolean).join(' ');
    if(type === 'entities') return h('div', { class: 'field' }, h('div', { class: 'field-hint' }, `Users, hosts, addresses, and files go into the entity list. ${app.case.entities.size ? `In the list: ${app.case.entities.size}.` : ''}`),
        h('div', {}, button('Add entities', () => showEntities(), { 'data-key': 'add-entities' })));
    const attrs = { class: `form-input${type === 'code' ? ' code-input' : ''}`, id: `f-${id}`, 'data-key': `f:${id}`, 'aria-describedby': hint ? `f-${id}-hint` : false, ...PRIVATE_FIELD, maxlength: LIMITS[type] || LIMITS.line,
        oninput: e => { setField(id, e.target.value); renderCaseBar(); } };
    const control = type === 'time' ? h('input', { ...attrs, maxlength: false, type: 'datetime-local', value: field(id).slice(0, 16) })
        : type === 'line' ? h('input', { ...attrs, type: 'text', value: field(id) })
        : h('textarea', { ...attrs, rows: type === 'code' ? 5 : 2, value: field(id) });
    return h('div', { class: 'field' }, h('label', { class: 'field-label', for: `f-${id}` }, label), hint && h('div', { class: 'field-hint', id: `f-${id}-hint` }, hint), control);
}

// === JS: Page Frame ===
function setView(view, focus = true) {
    app.view = view;
    if(view === 'step') foldFields();
    if(view === 'ai') app.ai.fence = newFence();
    app.tab = 'main';
    renderAll();
    document.querySelector('.pane-center').scrollTop = 0;
    if(focus) byId('view-title')?.focus({ preventScroll: true });
}
function setTab(tab) { app.tab = tab; renderCaseBar(); }
const hasCase = () => !!app.case.playbook;

function renderAll() {
    if(!['start', 'template'].includes(app.view) && !hasCase()) app.view = 'start';
    renderCaseState();
    renderView();
    renderCasePane();
}
// Everything outside the page in the middle.
function renderCaseState() { renderCaseBar(); renderUrgent(); renderPath(); }

function renderCaseBar() {
    const started = hasCase(), main = document.querySelector('main');
    main.dataset.tab = app.tab;
    // The template editor needs the whole width.
    main.classList.toggle('no-case', !started || app.view === 'template');
    byId('view-tabs').classList.toggle('hidden', !started);
    byId('pane-tabs').classList.toggle('hidden', !started || app.view === 'template');
    document.querySelectorAll('#view-tabs button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.view === app.view)));
    document.querySelectorAll('#pane-tabs button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.tab === app.tab)));
    ['new-case', 'save-case', 'urgent-btn'].forEach(id => byId(id).classList.toggle('hidden', !started));
    byId('save-case').title = app.dirty ? 'Save case. It has changes that are not saved.' : 'Save case to a file';
    byId('save-dot').classList.toggle('hidden', !app.dirty);
    const n = activeSigns().length;
    byId('urgent-btn').classList.toggle('on', n > 0);
    byId('urgent-count').textContent = n ? ` (${n})` : '';
    byId('urgent-btn').setAttribute('aria-expanded', String(app.urgentOpen && started));
}

// === JS: Urgent Panel ===
function toggleUrgent(open = !app.urgentOpen) {
    app.urgentOpen = open;
    app.tab = 'main';
    renderCaseState();
    if(open) { document.querySelector('.pane-center').scrollTop = 0; byId('urgent-title').focus({ preventScroll: true }); }
}
function changeSign(id, on) {
    setSign(id, on);
    renderCaseState();
    if(app.view === 'record' || app.view === 'conclude') renderView();
}
function actionRow(action, redraw) {
    const warn = destroysEvidence(action);
    return h('li', { class: 'action-row' }, h('div', {}, action.text, action.note && h('div', { class: 'field-hint' }, action.note), warn && h('div', { class: 'destroys' }, h('b', {}, 'Destroys evidence: '), warn)),
        choices(app.case.actions.get(action.key)?.status || '', { '': 'Not decided', ...ACTION_STATUS }, v => { setAction(action.key, v); renderCaseBar(); redraw(); }, { 'data-key': `action:${action.key}`, 'aria-label': `Status: ${action.text.slice(0, 80)}` }));
}
function renderUrgent() {
    const box = byId('urgent'), show = app.urgentOpen && hasCase();
    box.classList.toggle('hidden', !show);
    if(!show) return box.replaceChildren();
    const signs = activeSigns(), plan = containmentPlan();
    keepFocus(box, () => box.replaceChildren(
        h('div', { class: 'urgent-head' }, h('h2', { id: 'urgent-title', tabindex: '-1' }, 'Urgent: contain and escalate'), h('button', { class: 'icon-btn', 'aria-label': 'Close the urgent panel', title: 'Close', 'data-key': 'urgent-close', onclick: () => { toggleUrgent(false); byId('urgent-btn').focus(); } }, '×')),
        h('div', { class: 'urgent-body' },
            h('div', { class: 'sign-list', role: 'group', 'aria-label': 'Urgent signs' }, ...Object.entries(SIGNS).map(([id, s]) => h('label', { class: 'check-label' }, h('input', { type: 'checkbox', checked: signs.includes(id), 'data-key': `sign:${id}`, onchange: e => changeSign(id, e.target.checked) }), s.label))),
            h('p', { class: 'urgent-order' }, plan.first === 'contain' ? 'Damage is ongoing: contain first, then save what evidence is left.' : 'Save the evidence first, then contain. If damage is ongoing, tick it above and the order changes.'),
            ...plan.groups.map((g, i) => h('section', {}, h('h3', {}, `${i + 1}. ${g.title}`), h('ul', { class: 'action-list' }, ...g.actions.map(a => actionRow(a, afterAction))))),
            h('div', { class: 'button-row' }, bigButton('📣', 'Write the escalation', startEscalation, { 'data-key': 'escalate', class: 'btn-fancy btn-primary' })))));
}
function afterAction() {
    if(['record', 'conclude'].includes(app.view)) renderView();
    renderUrgent();
}
function startEscalation() {
    app.case.escalate = true;
    app.dirty = true;
    app.urgentOpen = false;
    setView('record');
}

// === JS: Path ===
const openLevels = new Map(); // level -> open or closed by hand
function renderPath() {
    const playbook = currentPlaybook(), box = byId('path');
    if(!hasCase()) return box.replaceChildren();
    if(!playbook) return box.replaceChildren(h('p', { class: 'empty-hint' }, 'The playbook of this case is not in this copy.'));
    const path = pathOf(playbook), left = stepsLeft(playbook), ids = Object.keys(playbook.steps);
    const count = ids.filter(id => stepState(playbook, id) !== 'none').length;
    const item = id => {
        const state = stepState(playbook, id), on = path.steps.includes(id) || left.includes(id);
        const words = { none: on ? 'open' : 'open, not on your path', gap: 'gap', done: 'answered' }[state];
        return h('li', {}, h('button', { class: `path-step ${state}${on ? '' : ' off'}`, 'data-key': `step:${id}`, 'aria-current': app.view === 'step' && id === app.case.step ? 'step' : false, onclick: () => goToStep(id) },
            h('span', { class: 'mark', 'aria-hidden': 'true' }, { none: '', gap: '?', done: '✓' }[state]), h('span', { class: 'path-name' }, playbook.steps[id].title), h('span', { class: 'sr-only' }, `, ${words}`)));
    };
    const levels = Object.entries(LEVELS).map(([level, name]) => {
        const mine = ids.filter(id => playbook.steps[id].level === Number(level));
        if(!mine.length) return null;
        const reached = mine.some(id => path.steps.includes(id) || id === app.case.step || stepState(playbook, id) !== 'none');
        const details = h('details', { open: openLevels.get(level) ?? reached }, h('summary', { 'data-key': `level:${level}`, onclick: () => openLevels.set(level, !details.open) }, `${level} ${name}`), h('ol', {}, ...mine.map(item)));
        return details;
    }).filter(Boolean);
    const others = app.case.trail.filter(id => id !== playbook.id);
    keepFocus(box, () => box.replaceChildren(
        h('div', { class: 'path-head' }, h('b', {}, playbook.title), app.playbooks.get(playbook.id).custom && h('span', { class: 'tag' }, 'Custom'),
            h('div', { class: 'field-hint' }, `${count} answered${left.length ? `, up to ${left.length} left` : ''}`),
            path.open && path.open !== app.case.step && button('Go to the first open step', () => goToStep(path.open), { 'data-key': 'first-open' })),
        ...levels,
        h('div', { class: 'path-foot' }, ...others.map(id => button(`Back to: ${playbookOf(id)?.title || id}`, () => switchPlaybook(id), { 'data-key': `trail:${id}`, disabled: !app.playbooks.has(id) })),
            button('Other playbooks', () => setView('start'), { 'data-key': 'other-playbooks' }))));
}

// === JS: Moving Through the Playbook ===
function goToStep(id) {
    app.case.step = id;
    setView('step');
}
function switchPlaybook(id) {
    if(!openPlaybook(id)) return showToast(`This copy has no playbook "${shown(id)}". Add it in Settings.`, 'warning');
    setView('step');
}
function chooseAnswer(step, answerId) {
    const raised = setAnswer(step, answerId);
    // Urgent things interrupt from any step.
    if(raised.length) app.urgentOpen = true;
    renderCaseState();
    renderView();
    if(raised.length) {
        announce(`Urgent: ${raised.map(s => SIGNS[s].label).join(', ')}. The containment steps are shown above.`);
        document.querySelector('.pane-center').scrollTop = 0;
        byId('urgent-title').focus({ preventScroll: true });
    }
}
function goNext() {
    const playbook = currentPlaybook(), found = playbook && readAnswer(playbook, app.case.step);
    if(!found) return showToast('Choose an answer first. "Can\'t tell" is one too.', 'warning');
    const go = resolveGo(found.answer);
    if(go.kind === 'step') return goToStep(go.id);
    if(go.kind === 'playbook') return switchPlaybook(go.id);
    if(go.id) setOutcome(go.id);
    setView('conclude');
}
function nextLabel(answer) {
    const go = resolveGo(answer);
    if(go.kind === 'step') return `Next: ${currentPlaybook().steps[go.id].title}`;
    if(go.kind === 'playbook') return `Open the playbook: ${playbookOf(go.id).title}`;
    return go.id ? `Conclude: ${OUTCOMES[go.id].label}` : 'Conclude';
}

// === JS: Tool Links ===
// Opens the recipe with the entities of the case that fit it. js/handoff.js does the sending.
function toolRow(t) {
    const { name } = SIBLINGS[t.app], { send, skip } = entitiesFor(t.use), hunt = t.app === 'totalhunt';
    const some = list => `${list.slice(0, 5).map(e => displayText(e.value)).join(', ')}${list.length > 5 ? ` and ${list.length - 5} more` : ''}`;
    const hint = send.length ? `Sends: ${some(send)}${skip.length ? `. Not sent, marked Clean: ${some(skip)}` : ''}` : t.use.length ? `Nothing to send yet. Fill in there, or add here first: ${t.use.map(x => ENTITY_TYPES[x].toLowerCase()).join(', ')}` : '';
    return h('li', {}, h('button', { class: 'link-btn', 'data-key': `tool:${t.app}:${t.recipe || t.label}`, onclick: () => openSibling(t.app, entitiesFor(t.use).send, t.recipe) }, `${hunt ? 'Open query' : 'Open'}: ${t.label || t.recipe || name}`),
        h('div', { class: 'field-hint' }, `${name}${t.recipe ? ` · ${t.recipe}` : ''}`), hint && h('div', { class: 'field-hint' }, hint),
        h('div', {}, h('b', {}, 'Look for: '), t.lookFor));
}

// === JS: Views ===
function renderView() {
    const box = byId('view');
    const build = { start: startView, intake: intakeView, step: stepView, checklist: checklistView, conclude: concludeView, record: recordView, ai: aiView, template: templateView }[app.view];
    keepFocus(box, () => { box.replaceChildren(...build().flat().filter(Boolean)); refreshIntake(); refreshAi(); });
    box.dataset.view = app.view;
    flagSecrets(box);
}
const viewTitle = text => h('h2', { id: 'view-title', tabindex: '-1' }, text);
function missingPlaybookView() {
    return [viewTitle('This playbook is not in this copy'), h('p', {}, `The case uses "${app.case.playbook}". Your answers and notes are kept, and the record still works. To continue, restore the playbook in Settings, or choose another one.`),
        h('div', { class: 'button-row' }, button('Open settings', openSettings), button('Other playbooks', () => setView('start')))];
}

// --- Start ---
function startView() {
    const started = hasCase();
    const list = [...app.playbooks.values()].sort((a, b) => app.favorites.includes(b.item.id) - app.favorites.includes(a.item.id));
    return [
        viewTitle(started ? 'Choose a playbook for this case' : 'What do you have?'),
        h('p', { class: 'lead' }, started ? 'Your answers, entities, and notes stay in the case.' : 'One question at a time, from an alert to a conclusion you can defend. The case record is written along the way.'),
        started ? h('div', { class: 'button-row' }, bigButton('↩️', 'Back to the case', () => setView('step')))
            : h('div', { class: 'start-cards' },
                h('button', { class: 'start-card', 'data-key': 'start-alert', onclick: startIntake }, h('span', { class: 'theme-emoji', 'aria-hidden': 'true' }, '🚨'), h('b', {}, 'I have an alert'), h('span', {}, 'Paste it, and get a playbook suggested.')),
                h('button', { class: 'start-card', 'data-key': 'start-open', onclick: pickCaseFile }, h('span', { class: 'theme-emoji', 'aria-hidden': 'true' }, '📂'), h('b', {}, 'Open a saved case'), h('span', {}, 'Continue from a case file.')),
                h('button', { class: 'start-card', 'data-key': 'start-example', onclick: () => startTour() }, h('span', { class: 'theme-emoji', 'aria-hidden': 'true' }, '🧪'), h('b', {}, 'Try the example'), h('span', {}, 'A finished case with a short tour. All data is invented.'))),
        h('h3', {}, 'I know what this is'),
        h('ul', { class: 'playbook-list' }, ...list.map(({ item, custom }) => {
            const fav = app.favorites.includes(item.id);
            return h('li', { class: 'playbook-item' },
                h('button', { class: 'playbook-open', 'data-key': `open:${item.id}`, onclick: () => started ? switchPlaybook(item.id) : startNewCase(item.id) }, h('b', {}, item.title), custom && h('span', { class: 'tag' }, 'Custom'), h('span', { class: 'field-hint' }, item.about)),
                h('button', { class: 'icon-btn', 'data-key': `copy:${item.id}`, 'aria-label': `Copy as custom: ${item.title}`, title: 'Copy as custom', onclick: () => copyAsCustom('customPlaybooks', item.id) }, '🧩'),
                h('button', { class: `icon-btn fav${fav ? ' on' : ''}`, 'data-key': `fav:${item.id}`, 'aria-pressed': String(fav), 'aria-label': `Favorite: ${item.title}`, title: 'Favorite', onclick: () => toggleFavorite(item.id) }, fav ? '★' : '☆'));
        })),
        !list.length && h('p', { class: 'empty-hint' }, 'No playbooks were loaded. Check that the data folder is next to index.html.'),
        h('div', { class: 'button-row' }, button('Edit report templates', () => openTemplateEditor(), { 'data-key': 'edit-templates' }))
    ];
}
function toggleFavorite(id) {
    app.favorites = app.favorites.includes(id) ? app.favorites.filter(x => x !== id) : [...app.favorites, id];
    save('favorites');
    renderView();
}

// --- Step ---
// Fields that were filled in earlier, on the alert page, start closed. Otherwise they push the answers off the screen.
let fold = { step: '', open: false };
const filledFields = step => (step?.fields || []).filter(id => FIELDS[id].type !== 'entities' && field(id).trim()).length;
function foldFields() {
    const id = app.case.step, step = currentPlaybook()?.steps[id];
    fold = { step: step?.fields?.length > 3 && filledFields(step) ? id : '', open: false };
}
function stepFields(id, step) {
    const fields = h('div', { class: 'fields' }, ...step.fields.map(fieldControl));
    if(fold.step !== id) return fields;
    const details = h('details', { class: 'more step-fields', open: fold.open }, h('summary', { 'data-key': 'fields', onclick: () => { fold.open = !details.open; } }, `What the alert says (${filledFields(step)} of ${step.fields.filter(x => FIELDS[x].type !== 'entities').length} filled in)`), fields);
    return details;
}
function stepView() {
    const playbook = currentPlaybook();
    if(!playbook) return missingPlaybookView();
    const id = app.case.step, step = playbook.steps[id], found = readAnswer(playbook, id);
    const given = found?.given, answer = found?.answer, teach = app.settings.teach;
    const change = patch => { changeAnswer(id, patch); renderCaseState(); renderView(); };
    const more = (title, items, open) => items?.length && h('details', { class: 'more', open }, h('summary', {}, title), bullets(items));
    return [
        h('div', { class: 'step-level' }, `Level ${step.level}: ${LEVELS[step.level]}`),
        viewTitle(step.ask),
        teach && h('p', { class: 'lead' }, step.why),
        step.fields && stepFields(id, step),
        h('div', { class: 'answers', role: 'group', 'aria-labelledby': 'view-title' }, ...step.answers.map((a, i) => h('button', { class: 'answer', 'data-key': `answer:${a.id}`, 'aria-pressed': String(answer?.id === a.id), onclick: () => chooseAnswer(id, a.id) },
            i < 9 && h('kbd', { 'aria-hidden': 'true' }, String(i + 1)), h('span', {}, a.label)))),
        answer && h('div', { class: 'given' },
            answer.id === 'unknown' && h('p', { class: 'note' }, h('b', {}, 'Recorded as a gap: '), answer.gap),
            answer.absence && h('div', { class: `note${given.covered ? ' ok' : ''}` }, h('p', {}, h('b', {}, 'Nothing found is not proof. '), 'It counts only if the search could have found it.'),
                h('label', { class: 'check-label' }, h('input', { type: 'checkbox', checked: given.covered, 'data-key': 'covered', onchange: e => change({ covered: e.target.checked }) }), `Confirmed: ${lowerFirst(step.coverage)}`)),
            h('div', { class: 'field' }, h('label', { class: 'field-label', for: 'evidence' }, answer.id === 'unknown' ? 'What did you try?' : 'What did you see, and where?'),
                h('textarea', { class: 'form-input', id: 'evidence', 'data-key': 'evidence', rows: 2, maxlength: LIMITS.long, ...PRIVATE_FIELD, value: given.evidence, oninput: e => { changeAnswer(id, { evidence: e.target.value }); renderCaseBar(); } })),
            answer.id !== 'unknown' && h('label', { class: 'basis' }, h('span', {}, 'How do you know?'), choices(given.basis, BASIS, v => change({ basis: v }), { 'data-key': 'basis' })),
            resolveGo(answer).missing && h('p', { class: 'field-hint' }, 'This copy has no specific playbook for this yet. This one continues.'),
            h('div', { class: 'button-row' }, bigButton('➡️', nextLabel(answer), goNext, { id: 'next', 'data-key': 'next', class: 'btn-fancy btn-primary', 'aria-keyshortcuts': 'Control+Enter Meta+Enter' }),
                button('Clear the answer', () => { clearAnswer(id); renderCaseState(); renderView(); byId('view-title').focus({ preventScroll: true }); }, { 'data-key': 'clear' }))),
        h('div', { class: 'help' },
            !teach && more('Why it matters', [step.why], false),
            more('How to check', step.how, teach),
            step.tools?.length && h('details', { class: 'more', open: teach }, h('summary', {}, 'Tools'), h('ul', { class: 'tools' }, ...step.tools.map(toolRow))),
            more('Watch out', step.traps, teach),
            more('Details by product and framework', step.vendor, false),
            teachSwitch())
    ];
}
const teachSwitch = () => h('label', { class: 'check-label' }, h('input', { type: 'checkbox', checked: app.settings.teach, 'data-key': 'teach', onchange: e => { app.settings.teach = e.target.checked; save('settings'); renderView(); } }), 'Show the explanations');

// --- Checklist ---
function checklistView() {
    const playbook = currentPlaybook();
    if(!playbook) return missingPlaybookView();
    const teach = app.settings.teach, path = [...pathOf(playbook).steps, ...stepsLeft(playbook)];
    const row = id => {
        const step = playbook.steps[id], state = stepState(playbook, id), found = readAnswer(playbook, id), given = found?.given;
        const change = patch => { changeAnswer(id, patch); renderCaseState(); renderView(); };
        return h('li', { class: `check-row ${state}` }, h('span', { class: 'mark', 'aria-hidden': 'true' }, { none: '', gap: '?', done: '✓' }[state]),
            h('div', { class: 'check-main' }, h('button', { class: 'link-btn', 'data-key': `go:${id}`, onclick: () => goToStep(id) }, step.title), !path.includes(id) && h('span', { class: 'field-hint' }, ' not on your path'), h('div', {}, step.ask),
                teach && step.how?.length > 0 && bullets(step.how),
                h('div', { class: 'check-answer no-print' },
                    choices(given?.answer || '', { '': 'Not answered', ...Object.fromEntries(step.answers.map(a => [a.id, a.label])) }, v => { if(v) chooseAnswer(id, v); else { clearAnswer(id); renderCaseState(); renderView(); } }, { 'data-key': `check:${id}`, 'aria-label': `Answer: ${step.title}` }),
                    found && found.answer.id !== 'unknown' && choices(given.basis, BASIS, v => change({ basis: v }), { 'data-key': `check-basis:${id}`, 'aria-label': `How you know: ${step.title}` })),
                h('p', { class: 'print-only' }, step.answers.map(a => `${found?.answer.id === a.id ? '☒' : '☐'}\u00a0${a.label}`).join('   ')),
                found?.answer.absence ? h('label', { class: 'check-label' }, h('input', { type: 'checkbox', checked: given.covered, 'data-key': `check-covered:${id}`, onchange: e => change({ covered: e.target.checked }) }), `Confirmed: ${lowerFirst(step.coverage)}`)
                    : teach && step.coverage && h('div', { class: 'field-hint' }, `If nothing is found, confirm: ${lowerFirst(step.coverage)}.`),
                found && h('textarea', { class: 'form-input no-print', rows: 1, 'data-key': `check-evidence:${id}`, 'aria-label': `Evidence: ${step.title}`, placeholder: found.answer.id === 'unknown' ? 'What did you try?' : 'What did you see, and where?', maxlength: LIMITS.long, ...PRIVATE_FIELD, value: given.evidence, oninput: e => { changeAnswer(id, { evidence: e.target.value }); renderCaseBar(); } }),
                h('p', { class: 'print-only' }, given?.evidence ? `Noted: ${displayText(redactSecrets(given.evidence).text)}` : 'Noted:')));
    };
    const titles = ids => ids.map(s => playbook.steps[s].title).join(', ');
    const plain = actions => h('ul', {}, ...actions.map(a => h('li', {}, a.text, a.note && h('span', { class: 'field-hint' }, ` ${a.note}`), destroysEvidence(a) && h('span', { class: 'field-hint' }, ` Destroys evidence: ${destroysEvidence(a)}`))));
    return [
        viewTitle(`Checklist: ${playbook.title}`),
        h('p', { class: 'lead no-print' }, 'The whole playbook on one page. Answers here and in the steps are the same.'),
        h('div', { class: 'button-row no-print' }, bigButton('🖨️', 'Print', () => window.print(), { 'data-key': 'print' }), teachSwitch()),
        ...Object.entries(LEVELS).flatMap(([level, name]) => {
            const ids = Object.keys(playbook.steps).filter(id => playbook.steps[id].level === Number(level));
            return ids.length ? [h('h3', {}, `Level ${level}: ${name}`), h('ul', { class: 'check-list' }, ...ids.map(row))] : [];
        }),
        ...containmentPlan().groups.flatMap(g => [h('h3', {}, g.title), plain(g.actions)]),
        ...Object.entries(OUTCOMES).flatMap(([id, o]) => [h('h3', {}, `Before you close as: ${o.label.toLowerCase()}`), h('p', {}, sentence(`Checks: ${titles(playbook.outcomes[id].needs)}`)), ...(playbook.outcomes[id].branches || []).map(b => h('p', {}, sentence(`If you went through "${playbook.steps[b.step].title}": ${titles(b.needs)}`))), plain(playbook.outcomes[id].actions)]),
        ...aboutPlaybook(playbook)
    ];
}
// Where the content comes from. The addresses are shown in full, because a custom playbook can name any.
function aboutPlaybook(playbook) {
    const { custom } = app.playbooks.get(playbook.id);
    return [h('h3', {}, 'About this playbook'),
        h('p', {}, `${custom ? 'Custom playbook. Nobody has checked it for TotalTriage.' : `Version ${playbook.version}, last checked ${playbook.reviewed}.`} It is guidance: your organization's own procedures come first.`),
        playbook.sources.length > 0 && h('details', { class: 'more' }, h('summary', { 'data-key': 'sources' }, `Sources (${playbook.sources.length})`), h('ul', {}, ...playbook.sources.map(url => h('li', {}, h('button', { class: 'link-btn', 'data-key': `source:${url}`, onclick: () => openExternal(url) }, url)))))];
}

// --- Print ---
// The record is a text field, and a printer shows only the part that is scrolled into view. A copy is printed instead.
function preparePrint() {
    if(app.view === 'checklist') renderView();
    if(app.view !== 'record') return;
    const text = app.edited ? app.edited.text : buildRecord().text;
    byId('print-record')?.remove();
    byId('view').append(h('pre', { class: 'print-only', id: 'print-record' }, app.exports.redact ? redactSecrets(text).text : text));
}
const endPrint = () => byId('print-record')?.remove();

// --- Conclude ---
function concludeView() {
    const c = app.case, playbook = currentPlaybook();
    if(!playbook) return missingPlaybookView();
    const redraw = () => { renderCaseState(); renderView(); };
    const checks = c.outcome ? neededChecks(c.outcome) : [], open = checks.filter(x => x.state !== 'done');
    return [
        viewTitle('What is your conclusion?'),
        h('p', { class: 'lead' }, 'You can change it at any time. Nothing in the case is lost.'),
        h('div', { class: 'answers', role: 'group', 'aria-label': 'Outcome' }, ...Object.entries(OUTCOMES).map(([id, o]) => h('button', { class: 'answer', 'data-key': `outcome:${id}`, 'aria-pressed': String(c.outcome === id), onclick: () => { setOutcome(c.outcome === id ? '' : id); redraw(); } }, h('span', {}, h('b', {}, o.label), h('span', { class: 'field-hint' }, ` ${o.hint}`))))),
        ...(c.outcome ? [
            h('h3', {}, 'What it rests on'),
            h('p', { class: open.length ? 'note' : 'note ok' }, open.length ? `${open.length} of ${checks.length} checks are open or have a gap. You can close without them, and the record says so.` : `All ${checks.length} checks are done.`),
            h('ul', { class: 'needs' }, ...checks.map(x => h('li', { class: x.state }, h('span', { class: 'mark', 'aria-hidden': 'true' }, { none: '', gap: '?', done: '✓' }[x.state]), h('button', { class: 'link-btn', 'data-key': `need:${x.id}`, onclick: () => goToStep(x.id) }, x.title), h('span', { class: 'field-hint' }, { none: ' skipped', gap: ' gap', done: ' done' }[x.state])))),
            h('h3', {}, 'Test the opposite'),
            h('div', { class: 'fields' }, fieldControl('opposite'),
                h('label', { class: 'basis' }, h('span', {}, 'Did you look for it?'), choices(c.tested, { '': 'Choose', ...TESTED }, v => { c.tested = v; app.dirty = true; redraw(); }, { 'data-key': 'tested' })),
                c.tested === 'found' && h('p', { class: 'note' }, 'Some of it was there. Explain it below, or lower the confidence.')),
            h('h3', {}, 'The conclusion'),
            h('div', { class: 'fields' }, h('label', { class: 'basis' }, h('span', {}, 'Confidence'), choices(c.confidence, { '': 'Choose', ...CONFIDENCE }, v => { c.confidence = v; app.dirty = true; renderCaseState(); }, { 'data-key': 'confidence' })),
                fieldControl('reasoning'), ...OUTCOMES[c.outcome].fields.map(fieldControl)),
            outcomeActions(c.outcome).length > 0 && h('h3', {}, 'Next actions'),
            h('ul', { class: 'action-list' }, ...outcomeActions(c.outcome).map(a => actionRow(a, () => {})))
        ] : []),
        h('h3', {}, 'For the record'),
        h('div', { class: 'fields' }, fieldControl('recommendations'), fieldControl('summary')),
        h('div', { class: 'button-row' }, bigButton('📄', 'Show the record', () => setView('record'), { 'data-key': 'to-record', class: 'btn-fancy btn-primary' }))
    ];
}

// --- Record ---
let sectionsOpen = false;
const openNotes = new Set(); // sections with an empty note field on the page

function recordView() {
    const c = app.case, x = app.exports, record = buildRecord(), template = currentTemplate();
    const suggested = suggestedTemplate(), differs = x.defang !== null && x.defang !== app.suite.defang;
    const set = patch => replaceEdits(() => { Object.assign(x, patch); renderView(); });
    const toggle = (label, checked, onchange, key) => h('label', { class: 'check-label' }, h('input', { type: 'checkbox', checked, 'data-key': key, onchange: e => onchange(e.target.checked) }), label);
    const templates = Object.fromEntries([...app.templates.values()].filter(t => !t.item.layer).map(({ item, custom }) => [item.id, `${item.name}${custom ? ' (custom)' : ''}${item.id === suggested ? ', fits the outcome' : ''}`]));
    return [
        viewTitle('Case record'),
        template && h('div', { class: 'export-options' },
            h('label', { class: 'basis' }, h('span', {}, 'Report template'), choices(template.id, templates, v => replaceEdits(() => useTemplate(v)), { 'data-key': 'template' })),
            button('Edit this template', () => openTemplateEditor(template.id), { 'data-key': 'edit-template' }),
            h('label', { class: 'basis' }, h('span', {}, 'Format'), choices(exportFormat(), { markdown: 'Markdown', text: 'Plain text' }, v => set({ format: v }), { 'data-key': 'format' })),
            toggle(`Defang indicators${differs ? ' (this export only)' : ''}`, exportDefang(), v => set({ defang: v === app.suite.defang ? null : v }), 'export-defang'),
            toggle(`Remove secrets${record.removed ? ` (${record.removed} removed)` : ''}`, x.redact, v => set({ redact: v }), 'export-redact'),
            toggle('Escalate this case', c.escalate, v => replaceEdits(() => { c.escalate = v; app.dirty = true; renderCaseBar(); renderView(); }), 'escalate-case')),
        c.escalate && h('div', { class: 'fields boxed' }, h('p', { class: 'field-hint' }, 'A summary and the actionable intelligence go on top. The notes below them stay as they are.'), fieldControl('escalationNeed'), fieldControl('escalationFrom'),
            escalationLayer() && h('div', {}, button('Edit the escalation template', () => openTemplateEditor(escalationLayer().id), { 'data-key': 'edit-escalation' }))),
        template && sectionsPanel(template, record),
        h('ul', { class: 'warnings', id: 'record-warnings', role: 'status' }, ...recordWarnings(record)),
        h('textarea', { class: 'form-input record-text', id: 'record-text', 'aria-label': 'Record text. You can edit it before you copy it', 'data-key': 'record-text', 'data-secret': 'Copy and Download leave them out while Remove secrets is on.', ...PRIVATE_FIELD, value: app.edited ? app.edited.text : record.text, oninput: e => editRecord(e.target.value) }),
        h('ul', { class: 'warnings', id: 'record-edits', role: 'status' }, ...editNotices(record)),
        h('div', { class: 'button-row' }, bigButton('📋', 'Copy', copyRecord, { 'data-key': 'copy-record', class: 'btn-fancy btn-primary' }), bigButton('💾', 'Download', downloadRecord, { 'data-key': 'download-record' }), bigButton('🖨️', 'Print', () => window.print(), { 'data-key': 'print-record' })),
        h('p', { class: 'field-hint' }, 'You can change the text above before you copy it. Read it before you share it: finding secrets is best effort. Saved files are not encrypted, and clipboard history can keep what you copy.')
    ];
}
// '' means the template that fits the outcome, also when the outcome changes later.
function useTemplate(id) {
    app.case.template = id === suggestedTemplate() ? '' : id;
    app.dirty = true;
    renderCaseBar();
    renderView();
}

// The sections of this record: each can be switched off or get a note, for this case only.
function sectionsPanel(template, record) {
    const c = app.case, seen = new Set(), layer = c.escalate ? escalationLayer() : null;
    const note = (key, name) => h('textarea', { class: 'form-input', rows: 2, 'aria-label': `Note on ${name}`, placeholder: 'Your note goes at the end of this section', 'data-key': `section-note:${key}`, maxlength: LIMITS.long, ...PRIVATE_FIELD, value: c.sections.get(key)?.note || '', oninput: e => { setSection(key, { note: e.target.value }); openNotes.add(key); renderCaseBar(); } });
    const rows = [...(layer?.sections || []), ...template.sections].filter(s => { const key = sectionKey(s); return !seen.has(key) && seen.add(key); }).map(s => {
        const key = sectionKey(s), name = sectionName(s), mine = c.sections.get(key), open = mine?.note || openNotes.has(key);
        return h('li', {}, h('div', { class: 'section-head' },
            h('label', { class: 'check-label' }, h('input', { type: 'checkbox', checked: !mine?.off, 'data-key': `section:${key}`, onchange: e => { const off = !e.target.checked; replaceEdits(() => { setSection(key, { off }); renderCaseBar(); renderView(); }); } }), h('span', {}, name, s.part && !record.filled.has(s.part) && h('span', { class: 'field-hint' }, ' nothing recorded'))),
            !open && button('Add a note', () => { openNotes.add(key); renderView(); focusKey(byId('view'), `section-note:${key}`); }, { 'data-key': `add-note:${key}`, 'aria-label': `Add a note: ${name}` })),
            open && note(key, name));
    });
    const lost = record.lostNotes.map(key => h('li', {}, h('div', { class: 'field-hint' }, `${noteName(key)}: this section is not in the template. The note stays in the case.`), note(key, noteName(key))));
    const changed = [...c.sections.keys()].filter(key => seen.has(key)).length;
    const details = h('details', { class: 'more sections-panel', open: sectionsOpen }, h('summary', { 'data-key': 'sections', onclick: () => { sectionsOpen = !details.open; } }, `Sections of this record${changed ? ` (${changed} changed)` : ''}`),
        h('p', { class: 'field-hint' }, 'Switch a section off, or add a note to it. This changes this case, not the template.'), h('ul', { class: 'section-list' }, ...rows, ...lost));
    return details;
}
const noteName = key => PARTS[key]?.title || 'A text section';

function recordWarnings(record) {
    const template = currentTemplate(), fits = templateOf(suggestedTemplate());
    const lost = [...record.unplaced.filter(p => p !== 'gaps').map(p => PARTS[p].title), ...record.lostNotes.map(key => `your note on ${PARTS[key] ? `"${PARTS[key].title}"` : 'a text section'}`)];
    return [
        ...record.warnings.map(w => h('li', {}, w)),
        lost.length > 0 && h('li', {}, `Not in this template: ${lost.join(', ')}. It stays in the case.`),
        app.case.outcome && fits && template && fits.id !== template.id && h('li', {}, `The template "${fits.name}" fits this outcome. `, button('Use it', () => replaceEdits(() => useTemplate(fits.id)), { 'data-key': 'use-fitting' })),
        app.case.escalate && !field('escalationNeed').trim() && escalationLayer()?.sections.some(s => s.part === 'escalation-intelligence') && h('li', {}, 'This escalation does not say what you need. Fill in "What I need", so the reader knows what to do.'),
        !app.exports.redact && h('li', {}, 'Passwords, tokens, and keys are not removed from this export.'),
        draftChanged() && h('li', {}, `Your changes to the template "${app.draft.name}" are not saved. `, button('Continue editing', () => setView('template'), { 'data-key': 'continue-template' }))
    ].filter(Boolean);
}
// The text is the user's own once they change it. It stays until they agree to replace it.
function editRecord(text) {
    const built = buildRecord().text;
    app.edited = text === built ? null : { text, base: app.edited ? app.edited.base : built, out: false };
}
function editNotices(record) {
    if(!app.edited) return [];
    const { text, base } = app.edited;
    return [
        h('li', {}, record.text === base ? 'You edited this text. The edits are not part of a saved case. ' : 'The case or the template changed after you edited this text. Your version is kept as it is. ',
            button(record.text === base ? 'Undo my edits' : 'Write it again from the case', () => replaceEdits(renderView), { 'data-key': 'drop-edits' })),
        exportDefang() && defangText(text) !== text && h('li', {}, 'An indicator in your version is not defanged. ', button('Defang it', () => { editRecord(defangText(text)); renderView(); byId('record-text').focus(); }, { 'data-key': 'defang-edits' }))
    ].filter(Boolean);
}
// Runs next at once, or after a confirmation if it would replace text the user edited.
function replaceEdits(next) {
    if(!app.edited) return next();
    renderView(); // shows the old choice again, in case the answer is no
    showWarningModal('Replace the record text you edited?\n\nIt is written again from the case, and your edits are lost.', () => { app.edited = null; next(); });
}
function refreshRecord() {
    if(app.view === 'ai') return scheduleAi();
    if(app.view !== 'record' || !byId('record-text')) return;
    const record = buildRecord();
    if(!app.edited) byId('record-text').value = record.text;
    // Only when they change, so they are not read out again with every key.
    [['record-warnings', recordWarnings(record)], ['record-edits', editNotices(record)]].forEach(([id, items]) => {
        const box = byId(id);
        if(items.map(x => x.textContent).join('\n') !== [...box.children].map(x => x.textContent).join('\n')) keepFocus(box, () => box.replaceChildren(...items));
    });
}
// The text that leaves the app. Secrets typed into an edited text are removed too, unless the user turned that off.
function finalRecord() {
    if(!app.edited) return { text: buildRecord().text, removed: 0 };
    const { text, count } = app.exports.redact ? redactSecrets(app.edited.text) : { text: app.edited.text, count: 0 };
    if(count) { app.edited.text = text; renderView(); }
    return { text, removed: count };
}
const removedNote = n => n ? ` Secrets removed from your edits: ${n}.` : '';
async function copyRecord() {
    const { text, removed } = finalRecord();
    const copied = await writeClipboard(text);
    if(copied && app.edited) app.edited.out = true;
    showToast(copied ? `Record copied!${removedNote(removed)}` : 'Copy failed', copied ? 'success' : 'error');
}
function downloadRecord() {
    const markdown = exportFormat() === 'markdown', { text, removed } = finalRecord();
    downloadText(text, `totaltriage-record-${fileStamp()}.${markdown ? 'md' : 'txt'}`, markdown ? 'text/markdown' : 'text/plain');
    if(app.edited) app.edited.out = true;
    showToast(`Saved to your downloads. The file is not encrypted.${removedNote(removed)}`, 'success');
}

// === JS: Case Pane ===
function renderCasePane() {
    byId('case-notes').value = field('notes');
    renderEntities(); renderTimeline(); renderOwnActions();
    flagSecrets(document.querySelector('.pane-right'));
}
function showEntities() {
    setTab('case');
    byId('entities-box').open = true;
    byId('entity-input').focus();
}
function renderEntities() {
    const list = [...app.case.entities], box = byId('entity-list');
    byId('entity-count').textContent = list.length ? ` (${list.length})` : '';
    byId('entity-send').classList.toggle('hidden', !list.length);
    keepFocus(box, () => box.replaceChildren(...list.map(([key, e], i) => {
        const name = displayText(e.value), set = patch => { Object.assign(e, patch); app.dirty = true; renderCaseBar(); refreshRecord(); if(patch.verdict && app.view === 'step') renderView(); };
        return h('li', { class: 'entity' }, h('div', { class: 'entity-head' }, h('span', { class: 'tag' }, e.sub || ENTITY_TYPES[e.type]), h('span', { class: 'entity-value' }, name), secretTag(e.value),
            h('button', { class: 'chip-x', 'aria-label': `Remove ${name}`, title: 'Remove', 'data-key': `remove:${i}`, onclick: () => { app.case.entities.delete(key); app.dirty = true; renderAll(); if(!focusKey(box, `remove:${Math.max(0, i - 1)}`)) byId('entity-input').focus(); } }, '×')),
            h('div', { class: 'entity-row' }, choices(e.verdict, Object.fromEntries(VERDICTS.map(v => [v, v])), v => set({ verdict: v }), { 'data-key': `verdict:${i}`, 'aria-label': `Verdict: ${name}` }),
                choices(e.role, { '': 'No role', ...ROLES }, v => set({ role: v }), { 'data-key': `role:${i}`, 'aria-label': `Role: ${name}` })),
            h('input', { class: 'form-input', type: 'text', placeholder: 'Note', 'aria-label': `Note: ${name}`, maxlength: LIMITS.long, 'data-key': `note:${i}`, ...PRIVATE_FIELD, value: e.note, oninput: ev => set({ note: ev.target.value }) }));
    })));
}
// Adds clean { type, sub, value } records that are not in the case yet. Returns how many.
function addParts(parts, rejected = []) {
    const c = app.case;
    let added = 0;
    parts.forEach(e => {
        const key = `${e.type}\n${e.value}`;
        if(c.entities.has(key)) return;
        if(c.entities.size >= LIMITS.entities) { if(!rejected.includes('The list is full.')) rejected.push('The list is full.'); return; }
        c.entities.set(key, { type: e.type, sub: e.sub, value: e.value, verdict: 'Untriaged', role: '', note: '' });
        added++;
    });
    if(added) app.dirty = true;
    return added;
}
// One name per line, or a list as TotalOSINT writes it: commas, "or", "and", bullets, and quotes.
function splitList(text, type) {
    if(['process', 'file'].includes(type)) return text.split(/\r?\n/).map(trimSpaces);
    return text.split(/[\r\n,;]|[ \t]+(?:or|and)[ \t]+/i).map(s => trimSpaces(trimSpaces(s).replace(/^[-*][ \t]+/, '')).replace(/^(["'`])(.*)\1$/, '$2'));
}
// Adds the entities in a text. Detect finds indicators anywhere in it, the other types take one per line or comma.
function addEntities(text, type) {
    if(text.length > LIMITS.paste) return { added: 0, rejected: [`The text is too long (limit ${LIMITS.paste} characters).`] };
    const rejected = [];
    const parts = type === 'detect' ? tokenize(text).map(t => ({ type: t.cat, sub: t.sub, value: t.val }))
        : splitList(text, type).filter(Boolean).map(raw => cleanEntity(type, raw) || (rejected.push(`${showCodes(raw.slice(0, 80))} is not a ${ENTITY_TYPES[type].toLowerCase()} name`), null)).filter(Boolean);
    const added = addParts(parts, rejected);
    if(!parts.length && !rejected.length) rejected.push('No indicators found. For a user, host, process, or file, choose the type.');
    return { added, rejected };
}
function submitEntities() {
    const input = byId('entity-input');
    if(!input.value.trim()) return input.focus();
    if(looksLikePacket(input.value)) { receivePacket(input.value); if(packet) input.value = ''; return; }
    const { added, rejected } = addEntities(input.value, byId('entity-type').value);
    if(added || !rejected.length) input.value = '';
    byId('entity-problems').textContent = rejected.slice(0, 3).join(' ') + (rejected.length > 3 ? ` And ${rejected.length - 3} more.` : '');
    announce(`${added} added.`);
    renderCaseBar(); renderEntities(); renderView();
    flagSecret(input);
    input.focus();
}
function removeRow(list, item, redraw, input) { list.splice(list.indexOf(item), 1); app.dirty = true; renderCaseBar(); redraw(); refreshRecord(); byId(input).focus(); }
function renderTimeline() {
    const rows = [...app.case.timeline].sort((a, b) => a.at.localeCompare(b.at));
    byId('timeline-count').textContent = rows.length ? ` (${rows.length})` : '';
    byId('timeline-list').replaceChildren(...rows.map(x => h('li', {}, h('div', { class: 'row-text' }, h('b', {}, showTime(x.at)), ` ${displayText(x.text)}`), h('button', { class: 'chip-x', 'aria-label': `Remove the event at ${showTime(x.at)}`, title: 'Remove', onclick: () => removeRow(app.case.timeline, x, renderTimeline, 'timeline-text') }, '×'))));
}
function submitTimeline() {
    const at = byId('timeline-at'), text = byId('timeline-text');
    if(!isTime(at.value)) { showToast('Enter the event time in UTC.', 'warning'); return at.focus(); }
    if(!text.value.trim()) return text.focus();
    if(app.case.timeline.length >= LIMITS.rows) return showToast('The timeline is full.', 'warning');
    app.case.timeline.push({ at: at.value, text: text.value.trim(), recorded: now() });
    app.dirty = true;
    text.value = '';
    renderCaseBar(); renderTimeline(); refreshRecord();
    flagSecret(text);
    text.focus();
}
function renderOwnActions() {
    const box = byId('own-actions');
    byId('own-count').textContent = app.case.ownActions.length ? ` (${app.case.ownActions.length})` : '';
    keepFocus(box, () => box.replaceChildren(...app.case.ownActions.map((a, i) => h('li', {}, h('div', { class: 'row-text' }, displayText(a.text), destroysEvidence(a) && h('div', { class: 'destroys' }, h('b', {}, 'Destroys evidence: '), destroysEvidence(a))),
        choices(a.status, { done: 'Done', todo: 'To do' }, v => { Object.assign(a, { status: v, at: now() }); app.dirty = true; renderCaseBar(); refreshRecord(); }, { 'data-key': `own:${i}`, 'aria-label': `Status: ${displayText(a.text).slice(0, 80)}` }),
        h('button', { class: 'chip-x', 'aria-label': `Remove ${displayText(a.text).slice(0, 80)}`, title: 'Remove', onclick: () => removeRow(app.case.ownActions, a, renderOwnActions, 'own-text') }, '×')))));
}
function submitOwnAction() {
    const input = byId('own-text');
    if(!input.value.trim()) return input.focus();
    if(app.case.ownActions.length >= LIMITS.rows) return showToast('The list is full.', 'warning');
    app.case.ownActions.push({ text: input.value.trim(), status: 'done', at: now() });
    app.dirty = true;
    input.value = '';
    renderCaseBar(); renderOwnActions(); refreshRecord();
    flagSecret(input);
    input.focus();
}
