// === JS: Catalog ===
// Joins the playbooks and report templates of every data file with the ones saved in this browser. Data files come
// first, and among them the built-in ones. A data file's custom item wins over a browser one with the same ID.
const KINDS = {
    customPlaybooks: { builtin: 'playbooks', store: 'playbooks', clean: cleanPlaybook, noun: 'Playbook', isBuiltinFile: name => name.startsWith('playbook-') },
    customReportTemplates: { builtin: 'reportTemplates', store: 'templates', clean: cleanReportTemplate, noun: 'Report template', isBuiltinFile: name => name === 'report-templates' }
};

function buildCatalog(kind, files, browser) {
    const { builtin, clean, noun, isBuiltinFile } = KINDS[kind];
    const items = new Map(), problems = [];
    const add = (raw, source, key) => {
        let item;
        try {
            item = clean(raw);
            // Only the shipped files can define built-in items, so nothing else can claim to be reviewed.
            if(!isCustomId(item.id) && (key === kind || !isBuiltinFile(source))) throw new Error(`${noun} "${item.id}": only an ID that starts with "custom." can be added`);
        } catch(e) { problems.push(source ? `${e.message} (data/${source}.js)` : e.message); return; }
        const old = items.get(item.id);
        if(!old) return items.set(item.id, { item, source, custom: isCustomId(item.id) });
        if(source) problems.push(`${noun} "${item.id}" is repeated (data/${source}.js). The first one is used.`);
        else if(JSON.stringify(old.item) !== JSON.stringify(item)) problems.push(`${noun} "${item.id}" differs from the one in data/${old.source}.js, which is used.`);
    };
    const names = Object.keys(files).sort((a, b) => isBuiltinFile(b) - isBuiltinFile(a) || DATA_FILES.indexOf(a) - DATA_FILES.indexOf(b));
    names.forEach(name => [builtin, kind].forEach(key => {
        const list = files[name]?.[key];
        if(Array.isArray(list)) list.forEach(raw => add(raw, name, key));
    }));
    browser.forEach(raw => add(raw, '', kind));
    return { items, problems };
}
