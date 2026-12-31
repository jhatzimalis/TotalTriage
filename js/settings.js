// === JS: Settings ===
function openSettings() {
    renderCustomList();
    renderAddresses();
    byId('import-errors').replaceChildren();
    openDialog('settings-modal');
}

// Shows app.suite in the UI. Saving is setSuite's job.
function applySuite() {
    const { theme, accent, defang: on } = app.suite;
    document.body.classList.toggle('theme-light', theme === 'light');
    document.body.dataset.accent = accent;
    const mark = (id, active) => {
        byId(id).classList.toggle('active', active);
        byId(id).setAttribute('aria-pressed', active);
    };
    ['dark', 'light'].forEach(x => mark(`theme-card-${x}`, x === theme));
    ACCENTS.forEach(x => mark(`accent-${x}`, x === accent));
    byId('set-defang').checked = on;
    byId('in-defang').checked = on;
    if(app.view === 'template') renderView();
    if(!hasCase()) return;
    renderCasePane();
    if(['record', 'checklist', 'step', 'ai'].includes(app.view)) renderView();
}

// --- Backup, Restore, Add items ---
async function generateBackup() {
    const text = JSON.stringify(makeBackup(), null, 2);
    byId('backup-area').value = text;
    const copied = await writeClipboard(text);
    if(app.settings.unbackedCustom) { app.settings.unbackedCustom = false; save('settings'); renderCustomList(); }
    showToast(copied ? 'Backup Generated & Copied!' : 'Backup Generated. Copy failed.', copied ? 'success' : 'warning');
}
function showImportErrors(errors) {
    byId('import-errors').replaceChildren(...errors.slice(0, 20).map(e => h('li', {}, showCodes(e))), ...(errors.length > 20 ? [h('li', {}, `and ${errors.length - 20} more`)] : []));
}
function readImport() {
    showImportErrors([]);
    try {
        const data = parseImport(byId('backup-area').value);
        showImportErrors(data.errors);
        return data;
    } catch(e) {
        showImportErrors([e.message]);
        showToast(e.message, 'error');
        return null;
    }
}
const importToast = (data, done) => showToast(data.errors.length ? `${done} ${data.errors.length} skipped: see the list in Settings.` : done, data.errors.length ? 'warning' : 'success');
const kindsIn = data => Object.keys(KINDS).filter(kind => data[kind]);

// Restore replaces each key the text holds.
function restoreBackup() {
    const data = readImport();
    if(!data) return;
    const run = () => {
        // Items that came with a backup are backed up already.
        applyImport(data, kindsIn(data).length ? false : undefined);
        renderCustomList();
        importToast(data, 'Restored.');
    };
    const removed = kindsIn(data).flatMap(kind => app[kind].filter(x => !data[kind].some(y => y.id === x.id)).map(x => x.id));
    if(!removed.length) return run();
    showWarningModal(`Restore replaces your custom items. These will be removed:\n\n${removed.join('\n')}`, run);
}
// Add items merges custom items and touches nothing else.
function addItems() {
    const data = readImport();
    if(!data) return;
    const kinds = kindsIn(data).filter(kind => data[kind].length);
    if(!kinds.length) return showToast('No custom items to add.', 'warning');
    const same = kinds.flatMap(kind => data[kind].filter(x => app[kind].some(y => y.id === x.id && JSON.stringify(x) !== JSON.stringify(y))).map(x => x.id));
    const run = () => {
        const merged = {};
        kinds.forEach(kind => {
            const mine = new Map(app[kind].map(x => [x.id, x]));
            data[kind].forEach(x => mine.set(x.id, x));
            merged[kind] = [...mine.values()];
        });
        if(kinds.some(kind => merged[kind].length > LIMITS.custom)) return showToast(`Nothing was added: the limit is ${LIMITS.custom} items of a kind.`, 'error');
        applyImport(merged, true);
        renderCustomList();
        importToast(data, 'Added.');
    };
    if(!same.length) return run();
    showWarningModal(`These custom items exist already and differ. Replace them?\n\n${same.join('\n')}`, run);
}

// An item as text for Add items or a data file, with a custom. ID.
function copyAsCustomText(kind, item) {
    const { id, version, reviewed, layer, ...rest } = JSON.parse(JSON.stringify(item));
    const name = kind === 'customPlaybooks' ? 'title' : 'name', custom = isCustomId(id);
    if(!custom) rest[name] = `${rest[name]} (copy)`.slice(0, LIMITS.short);
    return JSON.stringify({ [kind]: [{ id: custom ? id : `custom.${id}`.slice(0, 64), ...(layer && { layer }), ...rest }] }, null, 2);
}
async function copyAsCustom(kind, id) {
    const entry = app[KINDS[kind].store].get(id);
    if(!entry) return;
    const copied = await writeClipboard(copyAsCustomText(kind, entry.item));
    showToast(copied ? 'Copied. Edit it, then paste it in Settings and choose Add items.' : 'Copy failed', copied ? 'success' : 'error');
}
function removeCustom(kind, id) {
    const replaces = app[KINDS[kind].store].get(id)?.item.replaces;
    showWarningModal(`Remove the custom item ${id}?${replaces ? ' The built-in template is used again.' : ''}`, () => {
        applyImport({ [kind]: app[kind].filter(x => x.id !== id), ...(kind === 'customPlaybooks' && app.favorites.includes(id) && { favorites: app.favorites.filter(x => x !== id) }) }, true);
        renderCustomList();
    });
}
function renderCustomList() {
    const entries = Object.entries(KINDS).flatMap(([kind, { store, noun }]) => [...app[store].values()].filter(x => x.custom).map(x => ({ ...x, kind, noun })));
    byId('custom-list').replaceChildren(...(entries.length ? entries.map(({ item, source, kind, noun }) => h('li', {},
        h('span', { class: 'custom-name' }, h('b', {}, item.title || item.name), h('span', { class: 'text-muted' }, ` ${noun.toLowerCase()} · ${item.id} · ${source ? `data/${source}.js` : 'this browser'}`)),
        ...(kind === 'customReportTemplates' ? [button('Edit', () => openTemplateEditor(item.id), { 'aria-label': `Edit ${item.id}` })] : []),
        ...(source ? [] : [
            button('Copy', () => copyAsCustom(kind, item.id), { 'aria-label': `Copy ${item.id}` }),
            button('Remove', () => removeCustom(kind, item.id), { 'aria-label': `Remove ${item.id}` })
        ]))) : [h('li', { class: 'text-muted' }, 'None yet.')]));
    byId('backup-reminder').classList.toggle('hidden', !app.settings.unbackedCustom);
}

// --- Addresses of the other apps ---
function renderAddresses() {
    Object.entries(SIBLINGS).forEach(([id, { name, setting }]) => {
        byId(`${id}-url`).value = app.settings[setting] || '';
        byId(`${id}-note`).textContent = siblingUrl(name, app.settings[setting]) ? '' : 'This address cannot be opened from this page. A copy button is offered instead.';
    });
}
function setAddress(id, value) {
    const url = value.trim(), { setting } = SIBLINGS[id];
    if(url.length > 500 || badChar(url)) { showToast('That address is not valid.', 'error'); return renderAddresses(); }
    if(url) app.settings[setting] = url; else delete app.settings[setting];
    save('settings');
    renderAddresses();
}

// --- Reset ---
function confirmResetSite() {
    const tick = h('input', { type: 'checkbox', id: 'reset-suite' });
    showWarningModal(`Reset TotalTriage? This deletes your custom items, favorites, and settings in this browser.${hasUnsaved() ? ' The open case has changes that are not saved, and they will be lost.' : ''}${draftChanged() ? ' So will your changes to a report template.' : ''}`, () => {
        resetSite(tick.checked);
        app.dirty = false;
        app.edited = app.draft = null;
        location.reload();
    }, h('label', { class: 'flex-gap', style: 'margin-top:14px;' }, tick, 'Also reset Suite settings (theme, accent, defang in every app)'));
}
// Removes this app's keys by name, never localStorage.clear().
function resetSite(alsoSuite) {
    Object.values(KEYS).forEach(k => localStorage.removeItem(k));
    if(alsoSuite) localStorage.removeItem(SUITE_KEY);
}
