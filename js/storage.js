// === JS: Storage ===
// One key for each backup key, written only once the user changes it, so newer values in data/ still reach everyone.
// Case data is never stored.
const KEYS = {
    customPlaybooks: 'totaltriage_custom_playbooks', customReportTemplates: 'totaltriage_custom_report_templates',
    favorites: 'totaltriage_favorites', settings: 'totaltriage_settings'
};
const SUITE_KEY = 'totalsuite_settings';

function readStored(key) {
    try { return JSON.parse(localStorage.getItem(key)) ?? undefined; } catch(e) { return undefined; }
}
function writeStored(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); }
    catch(e) { showToast('Not saved: this browser refused to store it.', 'error'); }
}
function save(name) {
    writeStored(KEYS[name], name === 'settings' ? { ...app.settings, schemaVersion: SCHEMA_VERSION } : app[name]);
}

// The three shared settings. Until an app has written the shared key, TotalOSINT's own are read.
function readSuite() {
    const skip = () => {};
    const shared = localStorage.getItem(SUITE_KEY) === null ? readStored('totalosint_settings') : readStored(SUITE_KEY);
    return { theme: 'dark', accent: 'blue', defang: true, ...cleanSuite(dataFiles.defaults?.suite, skip), ...cleanSuite(shared, skip) };
}
function setSuite(key, value) {
    if(!Object.hasOwn(SUITE_VALUES, key) || !SUITE_VALUES[key].includes(value)) return;
    app.suite[key] = value;
    if(key === 'defang') app.exports.defang = null; // the shared setting clears the export's own choice
    writeStored(SUITE_KEY, { schemaVersion: 1, theme: app.suite.theme, accent: app.suite.accent, defang: app.suite.defang });
    applySuite();
}

function buildCatalogs() {
    return Object.entries(KINDS).flatMap(([kind, { store }]) => {
        const { items, problems } = buildCatalog(kind, dataFiles, app[kind]);
        app[store] = items;
        return problems;
    });
}

function loadState() {
    let bad = false, badCustom = 0;
    const fail = () => { bad = true; };
    const file = isObject(dataFiles.defaults) ? dataFiles.defaults : {};
    const stored = readStored(KEYS.favorites);
    app.settings = { teach: true, unbackedCustom: false, ...cleanSettings(file.settings, fail), ...cleanSettings(readStored(KEYS.settings), fail) };
    app.favorites = cleanFavorites(stored === undefined ? file.favorites : stored, fail) || [];
    app.suite = readSuite();
    Object.entries(KINDS).forEach(([kind, { clean }]) => {
        const list = readStored(KEYS[kind]);
        app[kind] = [];
        (Array.isArray(list) ? list.slice(0, LIMITS.custom) : []).forEach(raw => {
            try {
                const item = clean(raw);
                if(!isCustomId(item.id)) throw new Error('not custom');
                app[kind].push(item);
            } catch(e) { badCustom++; }
        });
    });
    const problems = buildCatalogs();
    if(badCustom) showToast(`Saved custom items that are not valid were skipped: ${badCustom}`, 'warning');
    if(bad) showToast('Some saved or default settings were invalid and were skipped.', 'warning');
    if(problems.length) showToast(problems.length === 1 ? problems[0] : `${problems[0]} (and ${problems.length - 1} more problems)`, 'warning');
    // A typo stops the whole file from running.
    DATA_FILES.filter(name => !isObject(dataFiles[name])).forEach(name => showToast(`data/${name}.js did not load. Check it for a typo.`, 'error'));
}

// === JS: Backup, Restore & Reset ===
function makeBackup() {
    const { unbackedCustom, ...settings } = app.settings;
    return { app: 'totaltriage', schemaVersion: SCHEMA_VERSION, customPlaybooks: app.customPlaybooks, customReportTemplates: app.customReportTemplates, favorites: app.favorites, settings, suite: app.suite };
}

// Returns the clean parts of a backup, a data file, or hand-written JSON, plus one message for each skipped record
// or value. Throws an Error if nothing can be used. The text is parsed as JSON and never run.
function parseImport(text) {
    const fail = msg => { throw new Error(`Nothing was imported: ${msg}`); };
    if(text.length > LIMITS.backup) fail('the text is too large (limit 1 MB)');
    // A data file can be pasted as it is: its comments and wrapper are dropped.
    const wrapped = text.replace(/^\ufeff?(\s*\/\/.*(\r?\n|$))+/, '').match(/^\s*totaltriageData\(\s*'[\w-]+'\s*,([\s\S]*)\)\s*;?\s*$/);
    let j;
    try { j = JSON.parse(wrapped ? wrapped[1] : text); } catch(e) { fail('it is not valid JSON'); }
    if(!isObject(j)) fail('no TotalTriage data found');
    if(j.kind === 'handoff') fail('this is a handoff packet, not a backup');
    if(j.app !== undefined && j.app !== 'totaltriage') fail('it was made by another app');
    if(j.case !== undefined) fail('this is a case file. Use Open case');
    const version = j.schemaVersion === undefined ? 1 : j.schemaVersion;
    if(!Number.isInteger(version) || version < 1) fail('the schema version is not valid');
    if(version > SCHEMA_VERSION) fail('it was made by a newer version of TotalTriage');

    const res = { errors: [] };
    const note = msg => res.errors.push(msg);
    Object.entries(KINDS).forEach(([kind, { builtin, clean, noun }]) => {
        const lists = [builtin, kind].filter(k => j[k] !== undefined);
        if(!lists.length) return;
        const found = new Map();
        lists.forEach(key => {
            if(!Array.isArray(j[key])) return note(`${key} must be a list`);
            if(j[key].length > LIMITS.custom) return note(`${key} holds more than ${LIMITS.custom} records`);
            j[key].forEach(raw => {
                try {
                    // Said first: a built-in record pasted here should not fail for reasons that only confuse.
                    if(isObject(raw) && typeof raw.id === 'string' && !raw.id.startsWith('custom.')) throw new Error(`${noun} "${shown(raw.id)}": this is not a custom ID. Use one that starts with "custom."`);
                    const item = clean(raw);
                    if(found.has(item.id)) throw new Error(`${noun} "${item.id}": the ID is repeated`);
                    found.set(item.id, item);
                } catch(e) { note(e.message); }
            });
        });
        // A list in which every record is bad must not empty the saved list.
        const empty = lists.every(k => Array.isArray(j[k]) && !j[k].length);
        if(found.size || empty) res[kind] = [...found.values()];
    });
    const favorites = cleanFavorites(j.favorites, note);
    if(favorites) res.favorites = favorites;
    const settings = cleanSettings(j.settings, note);
    if(Object.keys(settings).length) res.settings = settings;
    const suite = cleanSuite(j.suite, note);
    if(Object.keys(suite).length) res.suite = suite;
    if(Object.keys(res).length === 1) fail(res.errors[0] || 'no TotalTriage data found');
    return res;
}

// Saves what an import changed and redraws. Settings go last, because they carry the schema version.
function applyImport(data, changedCustom) {
    [...Object.keys(KINDS), 'favorites'].forEach(key => { if(data[key]) { app[key] = data[key]; save(key); } });
    if(data.settings || changedCustom !== undefined) {
        app.settings = { ...app.settings, ...data.settings };
        if(openDialogs.some(d => d.id === 'settings-modal')) renderAddresses();
        if(changedCustom !== undefined) app.settings.unbackedCustom = changedCustom;
        save('settings');
    }
    if(data.suite) Object.entries(data.suite).forEach(([k, v]) => setSuite(k, v));
    buildCatalogs();
    // An untouched template in the editor follows the import. One with changes stays.
    if(app.draft && !draftChanged()) app.draft = app.templates.has(app.draft.source) ? makeDraft(app.draft.source) : null;
    // The open case may use a playbook that has just come, gone, or changed.
    const playbook = currentPlaybook();
    if(playbook && !Object.hasOwn(playbook.steps, app.case.step)) app.case.step = pathOf(playbook).open || playbook.start;
    renderAll();
}
