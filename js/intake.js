// === JS: Alert Intake ===
// The five parts of an alert on one page. It writes to the same fields as the first step of a playbook, so nothing is
// asked twice. It suggests playbooks and says why, and the user decides.
const INTAKE = [
    { title: '1. Title', ask: 'What does it claim? A title is a label, not a finding.', fields: ['alertTitle', 'alertSource', 'alertTime'] },
    { title: '2. Description', ask: 'What is the rule meant to catch, and why is that bad? Vendor text is generic, so check that it fits.', fields: ['behavior'] },
    { title: '3. Logic', ask: 'What exactly made it fire? Look at the rule, not at the title.', fields: ['logic'] },
    { title: '4. Output', ask: 'What does the raw event say? Paste it instead of the summary.', fields: ['rawEvent'] }
];
// Not the description: rule texts link to documentation, and those addresses are not part of the event.
const SCANNED = ['alertTitle', 'logic', 'rawEvent'];
const entityKey = e => `${e.type}\n${e.value}`;

function startIntake() {
    startNewCase(START_PLAYBOOK);
    setView('intake');
}

// Indicators in the pasted text that are not in the case yet.
function foundEntities() {
    const found = new Map();
    SCANNED.forEach(id => tokenize(field(id)).forEach(t => {
        const e = { type: t.cat, sub: t.sub, value: t.val }, key = entityKey(e);
        if(!app.case.entities.has(key) && t.val.length <= LIMITS.value) found.set(key, e);
    }));
    return [...found.values()].slice(0, LIMITS.entities);
}
const tickedEntities = () => foundEntities().filter(e => !app.intakeSkip.has(entityKey(e)));

// === JS: Playbook Suggestions ===
// The whole rule: a word of the playbook ("match" in its data) appears in the alert. The best place counts, a title more
// than a raw event. Matching entity types add a point, but never suggest a playbook alone.
const PLACES = [['alertTitle', 'the title', 3], ['alertSource', 'the product and rule', 2], ['behavior', 'the description', 2], ['logic', 'the rule logic', 2], ['rawEvent', 'the raw event', 1]];
const asWords = s => ` ${s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim()} `;

// Up to three { item, custom, score, reasons }, best first. Without a match the list is empty, and generic.alert is used.
function suggestPlaybooks() {
    const texts = PLACES.map(([id, name, points]) => ({ text: asWords(field(id)), name, points }));
    const types = new Set([...app.case.entities.values(), ...tickedEntities()].map(e => e.type));
    return [...app.playbooks.values()].filter(({ item }) => item.id !== START_PLAYBOOK).map(({ item, custom }) => {
        const words = [...new Set(item.match.words.map(asWords))].filter(w => w.trim()).map(word => ({ word: word.trim(), place: texts.find(t => t.text.includes(word)) })).filter(x => x.place);
        if(!words.length) return null;
        const reasons = PLACES.map(([, name]) => [name, words.filter(x => x.place.name === name).map(x => `"${x.word}"`)]).filter(([, list]) => list.length)
            .map(([name, list]) => `${joinWords(list)} in ${name}`);
        const have = item.match.entities.filter(t => types.has(t));
        if(have.length) reasons.push(`the alert names: ${have.map(t => ENTITY_TYPES[t]).join(', ')}`);
        return { item, custom, score: words.reduce((n, x) => n + x.place.points, 0) + have.length, reasons };
    }).filter(Boolean).sort((a, b) => b.score - a.score).slice(0, 3);
}

// Adds what is ticked and typed, then opens the playbook. Answers, entities, and notes stay in the case.
function usePlaybook(id) {
    const rejected = ['user', 'host'].flatMap(type => addTyped(type));
    if(rejected.length) return;
    addParts(tickedEntities());
    if(id !== app.case.playbook) return switchPlaybook(id);
    setView('step');
}

// Users and hosts typed on the page. Text that is not a name stays in its field, with a message.
function addTyped(type) {
    const input = byId(`intake-${type}`), problem = byId(`intake-${type}-problem`);
    if(!input?.value.trim()) return [];
    const { rejected } = addEntities(input.value, type);
    problem.textContent = rejected.slice(0, 3).join(' ');
    if(rejected.length) input.focus(); else input.value = '';
    return rejected;
}

// === JS: Intake Page ===
// renderView fills the lists with refreshIntake once the page is there.
function typedField(type, label, hint) {
    const add = () => { addTyped(type); renderCaseBar(); renderEntities(); refreshIntake(); };
    return h('div', { class: 'field' }, h('label', { class: 'field-label', for: `intake-${type}` }, label), h('div', { class: 'field-hint', id: `intake-${type}-hint` }, hint),
        h('div', { class: 'typed-row' }, h('input', { class: 'form-input', type: 'text', id: `intake-${type}`, 'data-key': `intake-${type}`, maxlength: LIMITS.long, 'aria-describedby': `intake-${type}-hint`, ...PRIVATE_FIELD,
            onkeydown: e => { if(e.key === 'Enter' && !e.isComposing) { e.preventDefault(); add(); } } }), button('Add', add, { 'data-key': `intake-add-${type}`, 'aria-label': `Add: ${label}` })),
        h('p', { class: 'problems', id: `intake-${type}-problem`, role: 'status' }));
}
function intakeView() {
    return [
        viewTitle('What does the alert say?'),
        h('p', { class: 'lead' }, 'Five parts, in this order. Fill in what you have: every field can stay empty, and you can come back at any time.'),
        ...INTAKE.map(p => h('section', { class: 'intake-part' }, h('h3', {}, p.title), h('p', { class: 'field-hint' }, p.ask), h('div', { class: 'fields' }, ...p.fields.map(fieldControl)))),
        h('section', { class: 'intake-part' }, h('h3', {}, '5. Entities'), h('p', { class: 'field-hint' }, 'Who and what is involved, and which one is the actor? An address can be a NAT, VPN, or proxy that many people share.'),
            h('div', { id: 'intake-found' }),
            h('div', { class: 'fields' }, typedField('user', 'Users', 'Separate several with a comma. They are not found automatically.'), typedField('host', 'Hosts', 'Computer names, separated with a comma.')),
            h('p', { class: 'field-hint', id: 'intake-have' })),
        h('h3', {}, 'Choose a playbook'),
        h('p', { class: 'field-hint' }, 'The suggestions only compare words. Decide by what the raw event shows.'),
        h('ul', { class: 'playbook-list', id: 'intake-suggest' }),
        h('div', { class: 'button-row' }, button('All playbooks', () => { if(!addTyped('user').length && !addTyped('host').length) { addParts(tickedEntities()); setView('start'); } }, { 'data-key': 'intake-all' }))
    ];
}

let intakeTimer = 0;
function scheduleIntake() {
    if(app.view !== 'intake') return;
    clearTimeout(intakeTimer);
    intakeTimer = setTimeout(refreshIntake, 200);
}
// Redraws the parts that follow the text. The fields stay as they are, so typing is never interrupted.
function refreshIntake() {
    clearTimeout(intakeTimer);
    const found = byId('intake-found');
    if(app.view !== 'intake' || !found) return;
    const list = foundEntities(), have = [...app.case.entities.values()];
    keepFocus(found, () => found.replaceChildren(...(list.length ? [
        h('p', { class: 'field-hint' }, `Found in the text: ${list.length}. The ticked ones are added when you choose a playbook.`),
        h('ul', { class: 'found-list' }, ...list.map(e => {
            const key = entityKey(e);
            return h('li', {}, h('label', { class: 'check-label' }, h('input', { type: 'checkbox', checked: !app.intakeSkip.has(key), 'data-key': `found:${key}`, onchange: ev => { if(ev.target.checked) app.intakeSkip.delete(key); else app.intakeSkip.add(key); refreshIntake(); } }),
                h('span', { class: 'tag' }, e.sub), h('span', { class: 'entity-value' }, displayText(e.value)), secretTag(e.value)));
        }))
    ] : [h('p', { class: 'field-hint' }, 'Addresses, domains, hashes, and mail addresses in the title, the logic, and the raw event show up here.')])));
    byId('intake-have').textContent = have.length ? `Already in the case: ${have.slice(0, 10).map(e => displayText(e.value)).join(', ')}${have.length > 10 ? ` and ${have.length - 10} more` : ''}` : '';

    const suggested = suggestPlaybooks(), general = app.playbooks.get(START_PLAYBOOK);
    const rows = [...suggested, ...(general ? [{ ...general, reasons: [suggested.length ? 'fits every alert. Use it when you are not sure' : 'no specific playbook matches the text so far, and this one fits every alert'] }] : [])];
    const box = byId('intake-suggest');
    keepFocus(box, () => box.replaceChildren(...rows.map(({ item, custom, reasons }) => h('li', { class: 'playbook-item' },
        h('button', { class: 'playbook-open', 'data-key': `use:${item.id}`, onclick: () => usePlaybook(item.id) }, h('b', {}, item.title), custom && h('span', { class: 'tag' }, 'Custom'), item.id === app.case.playbook && item.id !== START_PLAYBOOK && h('span', { class: 'tag' }, 'Open now'),
            h('span', { class: 'field-hint' }, `Why: ${reasons.join('; ')}.`))))));
}

// === JS: Secret Flags ===
// Says so where text that looks like a password, token, or key is typed or pasted. Best effort, as in the export.
const SECRET_FIELDS = 'textarea:not([readonly]), input[type="text"]';
const secretTag = value => redactSecrets(value).count > 0 && h('span', { class: 'tag secret-tag', title: 'This may hold a password, token, or key' }, 'Secret?');
function flagSecret(el, say = false) {
    const { count } = redactSecrets(el.value), next = el.nextElementSibling, old = next?.classList.contains('secret-note') ? next : null;
    if(!count) return old?.remove();
    if(old?.dataset.count === String(count)) return;
    const note = h('div', { class: 'secret-note', 'data-count': count }, h('span', {}, `${count === 1 ? 'This may hold a password, token, or key.' : `This may hold ${count} passwords, tokens, or keys.`} ${el.dataset.secret || 'The record leaves them out, but a saved case file keeps them.'}`),
        button('Remove from this text', () => {
            const text = redactSecrets(el.value).text;
            el.value = el.maxLength > 0 ? text.slice(0, el.maxLength) : text;
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.focus();
        }));
    if(old) old.replaceWith(note); else el.after(note);
    if(say) announce('This may hold a secret.');
}
const flagSecrets = root => root.querySelectorAll(SECRET_FIELDS).forEach(el => flagSecret(el));
