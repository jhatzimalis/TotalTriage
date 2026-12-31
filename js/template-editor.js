// === JS: Template Editor ===
// One template at a time, as a draft in memory. Built-in templates and those of a data file are never changed: saving
// makes a custom template of the user's own, which can take the place of the built-in one.
let sectionCount = 0;
const draftSection = s => ({ uid: ++sectionCount, title: '', ...s, from: s.text === '' ? '' : sectionKey(s) });
// The record of a draft, not checked yet. id is '' until it is saved for the first time.
const draftItem = d => ({
    ...(d.id && { id: d.id }), name: d.name.trim(), ...(d.layer && { layer: d.layer }), ...(d.replaces && { replaces: d.replaces }), format: d.format, ...(d.showEmpty && { showEmpty: true }),
    sections: d.sections.map(s => s.part ? { part: s.part, title: s.title.trim() } : { text: s.text.replace(/\t/g, '    '), ...(s.title.trim() && { title: s.title.trim() }) })
});
const draftChanged = () => !!app.draft && JSON.stringify(draftItem(app.draft)) !== app.draft.base;

// A draft of a saved template.
function makeDraft(id) {
    const { item, source, custom } = app.templates.get(id);
    const d = { id: custom && !source ? id : '', source: id, name: item.name, layer: item.layer || '', replaces: custom ? item.replaces || '' : id, format: item.format, showEmpty: !!item.showEmpty, sections: item.sections.map(draftSection) };
    d.base = JSON.stringify(draftItem(d));
    return d;
}
// Runs next at once, or after a confirmation if the draft has changes.
function replaceDraft(next) {
    if(!draftChanged()) return next();
    if(app.view === 'template') renderView(); // shows the old choice again, in case the answer is no
    showWarningModal(`Discard your changes to the template "${app.draft.name}"?`, next);
}
function showDraft(draft) {
    app.draft = draft;
    closeDialog('settings-modal');
    setView('template');
}
// Without an ID: the draft that is open, or the template in use.
function openTemplateEditor(id = app.draft?.source ?? currentTemplate()?.id) {
    if(app.draft && app.draft.source === (id || '')) return showDraft(app.draft);
    if(!app.templates.has(id)) return showToast('No report template was loaded. Check data/report-templates.js.', 'error');
    replaceDraft(() => showDraft(makeDraft(id)));
}
function newTemplate() {
    replaceDraft(() => showDraft({ id: '', source: '', name: 'My template', layer: '', replaces: '', format: 'markdown', showEmpty: false, base: '', sections: ['summary', 'outcome', 'findings', 'gaps'].map(part => draftSection({ part, title: PARTS[part].title })) }));
}
function duplicateTemplate() {
    const d = app.draft; // its unsaved changes go into the copy
    showDraft({ ...d, id: '', source: '', replaces: '', base: '', name: `${d.name.slice(0, LIMITS.short - 7)} (copy)`, sections: d.sections.map(draftSection) });
}

// A free custom ID made from the name.
function freshTemplateId(name) {
    const slug = name.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48).replace(/-+$/, '') || 'template';
    let id = `custom.${slug}`;
    for(let n = 2; app.templates.has(id); n++) id = `custom.${slug}-${n}`;
    return id;
}
function saveTemplate() {
    const d = app.draft, showErrors = list => byId('template-errors').replaceChildren(...list.map(e => h('li', {}, showCodes(e))));
    showErrors([]);
    if(d.id && !draftChanged()) return showToast('There is nothing new to save.', 'warning');
    let item;
    try { item = cleanReportTemplate({ ...draftItem(d), id: d.id || freshTemplateId(d.name) }); }
    catch(e) { return showErrors([`Not saved. ${e.message}`]); }
    // Only one of the user's templates can take the place of a built-in one.
    const list = app.customReportTemplates.map(t => {
        if(t.id === item.id) return item;
        const { replaces, ...rest } = t;
        return replaces && replaces === item.replaces ? rest : t;
    });
    if(!list.includes(item)) list.push(item);
    if(list.length > LIMITS.custom) return showErrors([`Not saved. The limit is ${LIMITS.custom} templates.`]);
    const wasUsed = hasCase() && !item.layer && !!d.source && currentTemplate()?.id === d.source;
    if(hasCase()) followSections(d, item);
    app.draft = null;
    applyImport({ customReportTemplates: list }, true);
    // The open case keeps using the template that was just edited.
    if(wasUsed && currentTemplate().id !== item.id) { app.case.template = suggestedTemplate() === item.id ? '' : item.id; app.dirty = true; }
    app.draft = makeDraft(item.id);
    renderCaseBar();
    renderView();
    byId('view-title').focus({ preventScroll: true });
    showToast('Template saved in this browser. Generate a backup to keep it.', 'success');
}
// A text section is known by its text. When the text changes, the switch and note of the open case go along.
function followSections(d, item) {
    const kept = new Set(item.sections.map(sectionKey));
    item.sections.forEach((s, i) => {
        const from = d.sections[i].from, key = sectionKey(s), mine = app.case.sections.get(from);
        if(!mine || kept.has(from) || app.case.sections.has(key)) return;
        app.case.sections.delete(from);
        setSection(key, mine);
    });
}
function deleteTemplate() {
    const { id, name, replaces } = app.draft;
    showWarningModal(replaces ? `Go back to the built-in template? Your version "${name}" is deleted.` : `Delete the template "${name}"?`, () => {
        app.draft = null;
        applyImport({ customReportTemplates: app.customReportTemplates.filter(t => t.id !== id) }, true);
        const next = replaces || currentTemplate()?.id;
        if(app.templates.has(next)) showDraft(makeDraft(next)); else setView(hasCase() ? 'record' : 'start');
        showToast(replaces ? 'The built-in template is used again.' : 'Template deleted.', 'success');
    });
}

// --- Sections ---
function moveSection(uid, by) {
    const list = app.draft.sections, i = list.findIndex(s => s.uid === uid), to = i + by;
    if(to < 0 || to >= list.length) return;
    [list[i], list[to]] = [list[to], list[i]];
    renderView();
    // At the end of the list the button that was used is off, so the other one takes the focus.
    const off = by < 0 ? to === 0 : to === list.length - 1;
    focusKey(byId('view'), `${(by < 0) !== off ? 'up' : 'down'}:${uid}`);
    announce(`${sectionName(list[to])}: now ${to + 1} of ${list.length}.`);
}
function removeSection(uid) {
    const list = app.draft.sections, i = list.findIndex(s => s.uid === uid), [gone] = list.splice(i, 1);
    renderView();
    const next = list[Math.min(i, list.length - 1)];
    focusKey(byId('view'), next ? `remove-section:${next.uid}` : 'add-choice');
    announce(`${sectionName(gone)} removed.`);
}
function addSection(choice) {
    const [kind, id] = choice.split(':'), list = app.draft.sections;
    if(list.length >= 40) return showToast('A template can have 40 sections at most.', 'warning');
    const s = draftSection(kind === 'part' ? { part: id, title: PARTS[id].title } : { title: STATEMENTS[id].title, text: STATEMENTS[id].text });
    list.push(s);
    renderView();
    focusKey(byId('view'), `${s.part ? 'title' : 'text'}:${s.uid}`);
    announce(`${sectionName(s)} added as number ${list.length}.`);
}
function insertPlaceholder(uid, name) {
    const area = [...document.querySelectorAll('#view textarea')].find(x => x.dataset.key === `text:${uid}`);
    area.setRangeText(`{{${name}}}`, area.selectionStart, area.selectionEnd, 'end');
    area.dispatchEvent(new Event('input', { bubbles: true }));
    area.focus();
}
function sectionRow(s, i) {
    const d = app.draft, name = sectionName(s), last = d.sections.length - 1;
    const icon = (text, key, label, onclick, disabled) => h('button', { class: 'icon-btn', 'data-key': `${key}:${s.uid}`, 'aria-label': `${label}: ${name}`, title: label, onclick, disabled }, text);
    let placeholder = 'outcome';
    return h('li', { class: 'template-section' },
        h('div', { class: 'section-head' }, h('span', { class: 'section-number' }, `${i + 1}.`),
            h('input', { class: 'form-input', type: 'text', 'data-key': `title:${s.uid}`, 'aria-label': `Title of section ${i + 1}${s.part ? `, ${PARTS[s.part].title}` : ', your own text'}`, placeholder: s.part ? PARTS[s.part].title : 'No title', maxlength: LIMITS.short, 'data-secret': SECRET_IN_TEMPLATE, ...PRIVATE_FIELD, value: s.title, oninput: e => { s.title = e.target.value; refreshTemplate(); } }),
            icon('↑', 'up', 'Move up', () => moveSection(s.uid, -1), i === 0), icon('↓', 'down', 'Move down', () => moveSection(s.uid, 1), i === last), icon('×', 'remove-section', 'Remove', () => removeSection(s.uid))),
        s.part ? h('div', { class: 'field-hint section-kind' }, `Part of the record: ${PARTS[s.part].title}`) : h('div', { class: 'section-kind' },
            h('textarea', { class: 'form-input', rows: 3, 'data-key': `text:${s.uid}`, 'aria-label': `Text of section ${i + 1}`, placeholder: 'Your text, with placeholders if you like', maxlength: 4000, 'data-secret': SECRET_IN_TEMPLATE, ...PRIVATE_FIELD, value: s.text, oninput: e => { s.text = e.target.value; refreshTemplate(); } }),
            h('div', { class: 'placeholder-row' }, choices(placeholder, Object.fromEntries(Object.keys(PLACEHOLDERS).map(p => [p, `{{${p}}}`])), v => { placeholder = v; }, { 'data-key': `placeholder:${s.uid}`, 'aria-label': `Placeholder for section ${i + 1}` }), button('Insert', () => insertPlaceholder(s.uid, placeholder), { 'data-key': `insert:${s.uid}`, 'aria-label': `Insert the placeholder into section ${i + 1}` }))));
}
const SECRET_IN_TEMPLATE = 'A template is saved in this browser and in backups. Do not keep secrets in it.';

// --- Page ---
// What the preview is made from: the open case, or the example.
let previewCase = 'case';
function templatePreview() {
    const d = app.draft, item = draftItem(d);
    let c = app.case;
    if(!hasCase() || previewCase === 'example') {
        try { c = parseCaseFile(JSON.stringify(dataFiles['example-case'] ?? null)).case; }
        catch(e) { return { text: '', notes: ['The example case was not loaded. Check data/example-case.js.'] }; }
    }
    return withCase(c, () => {
        const record = d.layer ? buildRecord({ layer: item, preview: true, format: d.format }) : buildRecord({ template: item, layer: null, preview: true, format: d.format });
        const lost = d.layer ? [] : record.unplaced.filter(p => p !== 'gaps').map(p => PARTS[p].title);
        return { text: record.text, notes: [...record.warnings, ...(lost.length ? [`This case also holds: ${lost.join(', ')}.`] : [])] };
    });
}
// Updates what follows the fields. The fields stay as they are, so typing is never interrupted.
function refreshTemplate() {
    const { text, notes } = templatePreview();
    byId('template-preview').value = text;
    const box = byId('template-warnings');
    if([...box.children].map(x => x.textContent).join('\n') !== notes.join('\n')) box.replaceChildren(...notes.map(n => h('li', {}, n)));
    const changed = draftChanged(), state = changed ? 'Not saved yet.' : app.draft.id ? 'Saved.' : 'No changes.';
    if(byId('template-state').textContent !== state) byId('template-state').textContent = state;
    [...document.querySelectorAll('#view [data-key="discard-template"]')].forEach(b => { b.disabled = !changed || !app.draft.source; });
}
function templateView() {
    if(!app.draft) { const first = currentTemplate(); if(!first) return [viewTitle('Report templates'), h('p', {}, 'No report template was loaded. Check data/report-templates.js.')]; app.draft = makeDraft(first.id); }
    const d = app.draft, saved = app.templates.has(d.source) ? d.source : '';
    const all = Object.fromEntries([...(saved ? [] : [['', 'New template, not saved']]), ...[...app.templates.values()].map(({ item, custom }) => [item.id, `${item.name}${custom ? ' (custom)' : ''}`])]);
    const uses = d.layer ? { '': 'Not used', escalation: 'Every escalation' } : { '': 'Only when I choose it', ...Object.fromEntries(Object.entries(OUTCOMES).map(([id, o]) => [o.template, `Outcome: ${o.label}${id === 'inconclusive' ? ', and open cases' : ''}`])) };
    const used = new Set(d.sections.map(s => s.part)), parts = Object.keys(PARTS).filter(p => !used.has(p) && (d.layer || !p.startsWith('escalation-')));
    const add = { ...Object.fromEntries(Object.entries(STATEMENTS).map(([id, s]) => [`text:${id}`, `Text: ${s.name}`])), ...Object.fromEntries(parts.map(p => [`part:${p}`, `Part: ${PARTS[p].title}`])) };
    let choice = 'text:own';
    const preview = templatePreview(), changed = draftChanged();
    const line = (label, control) => h('label', { class: 'template-line' }, h('span', { class: 'field-label' }, label), control);
    return [
        viewTitle('Report templates'),
        h('p', { class: 'lead' }, 'A template decides what a record shows, and in what order. The case keeps everything. Do not put case data in a template: it is saved in this browser and in backups.'),
        h('div', { class: 'export-options' },
            h('label', { class: 'basis' }, h('span', {}, 'Template'), choices(saved, all, v => { if(v) openTemplateEditor(v); }, { 'data-key': 'pick-template' })),
            button('New', newTemplate, { 'data-key': 'new-template' }), button('Duplicate', duplicateTemplate, { 'data-key': 'duplicate-template' }),
            d.id && button(d.replaces ? 'Reset to built-in' : 'Delete', deleteTemplate, { 'data-key': 'delete-template' }),
            button(hasCase() ? 'Back to the record' : 'Back to the start', () => setView(hasCase() ? 'record' : 'start'), { 'data-key': 'leave-template' })),
        h('div', { class: 'editor-grid' },
            h('section', { 'aria-label': 'Template' },
                !d.id && saved && h('p', { class: 'field-hint' }, app.templates.get(saved).custom ? 'This template comes from a data file, which stays as it is. Saving makes your own version.' : 'The built-in template stays as it is. Saving makes your own version, and you can go back at any time.'),
                h('div', { class: 'template-lines' },
                    line('Name', h('input', { class: 'form-input', type: 'text', 'data-key': 'template-name', maxlength: LIMITS.short, 'data-secret': SECRET_IN_TEMPLATE, ...PRIVATE_FIELD, value: d.name, oninput: e => { d.name = e.target.value; refreshTemplate(); } })),
                    line('Use it for', choices(d.replaces, uses, v => { d.replaces = v; refreshTemplate(); }, { 'data-key': 'template-use' })),
                    !d.layer && line('Format', choices(d.format, { markdown: 'Markdown', text: 'Plain text' }, v => { d.format = v; refreshTemplate(); }, { 'data-key': 'template-format' }))),
                h('label', { class: 'check-label' }, h('input', { type: 'checkbox', checked: d.showEmpty, 'data-key': 'template-empty', onchange: e => { d.showEmpty = e.target.checked; refreshTemplate(); } }), 'Show sections that have nothing in them'),
                h('h3', {}, 'Sections'),
                h('ul', { class: 'section-list' }, ...d.sections.map(sectionRow)),
                h('div', { class: 'placeholder-row' }, choices(choice, add, v => { choice = v; }, { 'data-key': 'add-choice', 'aria-label': 'Section to add' }), button('Add section', () => addSection(choice), { 'data-key': 'add-section' })),
                h('p', { class: 'field-hint' }, 'Placeholders such as {{outcome}} are filled in from the case. Markdown signs in your text show as you typed them.'),
                h('ul', { class: 'import-errors', id: 'template-errors', role: 'alert' }),
                h('div', { class: 'button-row' }, bigButton('💾', d.id ? 'Save template' : 'Save as my own', saveTemplate, { 'data-key': 'save-template', class: 'btn-fancy btn-primary' }),
                    button('Discard changes', () => replaceDraft(() => showDraft(makeDraft(d.source))), { 'data-key': 'discard-template', disabled: !changed || !saved }),
                    h('span', { class: 'field-hint', id: 'template-state', role: 'status' }, changed ? 'Not saved yet.' : d.id ? 'Saved.' : 'No changes.'))),
            h('section', { 'aria-label': 'Preview' },
                h('div', { class: 'preview-head' }, h('b', {}, 'Preview'), hasCase() ? choices(previewCase, { case: 'This case', example: 'The example case' }, v => { previewCase = v; refreshTemplate(); }, { 'data-key': 'preview-case', 'aria-label': 'Preview with' }) : h('span', { class: 'field-hint' }, 'with the example case')),
                hasCase() && h('p', { class: 'field-hint' }, 'The template by itself, without the switches and notes of the case.'),
                h('ul', { class: 'warnings', id: 'template-warnings', role: 'status' }, ...preview.notes.map(n => h('li', {}, n))),
                h('textarea', { class: 'form-input record-text', id: 'template-preview', readonly: true, 'aria-label': 'Preview', 'data-key': 'template-preview', ...PRIVATE_FIELD, value: preview.text })))
    ];
}
