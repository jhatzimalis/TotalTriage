// === JS: Report Templates ===
// Placeholders for the text sections of a template. Each value is put in once and never expanded again.
const NOT_RECORDED = '(not recorded)';
const PLACEHOLDERS = {
    outcome: () => app.case.outcome ? OUTCOMES[app.case.outcome].label : 'Open',
    confidence: () => CONFIDENCE[app.case.confidence],
    alertTitle: () => field('alertTitle').trim(),
    alertSource: () => field('alertSource').trim(),
    alertTime: () => showTime(field('alertTime')),
    users: () => namesOf(entitiesOf('user')),
    hosts: () => namesOf(entitiesOf('host')),
    indicators: () => namesOf(entitiesOf(...INDICATORS)),
    firstSeen: () => showTime(timelineRows()[0]?.at),
    lastSeen: () => showTime(timelineRows().slice(-1)[0]?.at),
    confirmedBy: () => field('confirmedBy').trim(),
    nextReview: () => showTime(field('nextReview')),
    today: () => new Date().toISOString().slice(0, 10)
};
function fillPlaceholders(text, unknown) {
    return text.replace(/\{\{([^{}\n]{0,60})\}\}/g, (all, name) => {
        if(!Object.hasOwn(PLACEHOLDERS, name)) { unknown.push(all); return all; }
        return PLACEHOLDERS[name]() || NOT_RECORDED;
    });
}

// Text to start a section from. In a template it is the user's own text and can be changed.
const STATEMENTS = {
    own: { name: 'your own', title: '', text: '' },
    opening: { name: 'opening line', title: '', text: 'This record covers the alert "{{alertTitle}}" from {{alertSource}}, about an event at {{alertTime}}.' },
    result: { name: 'outcome line', title: '', text: 'Outcome: {{outcome}}. Confidence: {{confidence}}. Activity seen from {{firstSeen}} to {{lastSeen}}.' },
    authorized: { name: 'authorized activity', title: '', text: 'The activity was authorized. {{confirmedBy}} confirmed it.' },
    ask: { name: 'escalation request', title: 'Please reply', text: 'Please confirm that you have received this, and say who decides and by when.' },
    review: { name: 'next review', title: '', text: 'This case stays under review. Next look: {{nextReview}}.' },
    closing: { name: 'closing line', title: '', text: 'Closed as {{outcome}} on {{today}}. Reopen it if new evidence appears.' }
};

const templateOf = id => app.templates.get(id)?.item;
// A custom template can take the place of a built-in one ("replaces"). One saved in this browser wins over a data file.
function replacementOf(id) {
    const list = [...app.templates.values()].filter(x => x.item.replaces === id);
    return (list.find(x => !x.source) || list[0])?.item;
}
const suggestedTemplate = () => { const id = OUTCOMES[app.case.outcome || 'inconclusive'].template; return replacementOf(id)?.id || id; };
// The user's choice, or the one that fits the outcome.
const currentTemplate = () => templateOf(app.case.template) || templateOf(suggestedTemplate()) || [...app.templates.values()].map(x => x.item).find(t => !t.layer);
const escalationLayer = () => replacementOf('escalation') || templateOf('escalation') || null;
const exportDefang = () => app.exports.defang ?? app.suite.defang;
const exportFormat = () => app.exports.format || currentTemplate().format;

// What a case's switches and notes are kept under, so they follow a section into every template that has it: the part,
// or a hash (FNV-1a) of the user's own text. The hash keeps template text out of case files.
const hashText = s => [...new TextEncoder().encode(s)].reduce((n, b) => Math.imul(n ^ b, 16777619) >>> 0, 2166136261).toString(16).padStart(8, '0');
const sectionKey = s => s.part || `text-${hashText(`${s.title || ''}\n${s.text}`)}`;
const isSectionKey = key => typeof key === 'string' && (Object.hasOwn(PARTS, key) || /^text-[0-9a-f]{8}$/.test(key));
const sectionName = s => s.title || (s.part ? PARTS[s.part].title : `Text: ${s.text.trim().slice(0, 40)}`);

// Runs fn as if c were the open case.
function withCase(c, fn) {
    const open = app.case;
    app.case = c;
    try { return fn(); } finally { app.case = open; }
}

// The record as text. The escalation goes on top, and the notes under it stay as they are. A preview shows a template
// by itself, without the switches and notes of the case.
function buildRecord({ template = currentTemplate(), layer = app.case.escalate ? escalationLayer() : null, format, preview = false, defang: defanged = exportDefang(), redact = app.exports.redact, showAll = false } = {}) {
    if(!template) return { text: '', removed: 0, warnings: ['No report template was loaded. Check data/report-templates.js.'], unplaced: [], lostNotes: [], filled: new Set() };
    const unknown = [], noted = new Set(), own = preview ? new Map() : app.case.sections;
    const built = Object.fromEntries(Object.keys(PARTS).map(p => [p, PARTS[p].build().filter(b => b.text)]));
    const filled = new Set(Object.keys(PARTS).filter(p => built[p].length));
    const read = t => t.sections.map(s => {
        const key = sectionKey(s), mine = own.get(key);
        if(mine?.off) return { blocks: [] }; // showAll is for the AI prompt: it names empty sections too
        const blocks = s.part ? [...built[s.part]] : [{ plain: true, text: fillPlaceholders(s.text, unknown) }].filter(b => b.text.trim());
        if(mine?.note.trim() && !noted.has(key)) blocks.push({ plain: true, text: mine.note.trim() });
        noted.add(key);
        if(!blocks.length && (t.showEmpty || showAll)) blocks.push({ plain: true, text: 'Nothing recorded.' });
        return { title: s.title, blocks };
    }).filter(s => s.blocks.length);
    const { text, removed } = writeSections([...(layer ? read(layer) : []), ...read(template)], { format: format || exportFormat(), defang: defanged, redact });
    // What the case holds and this record has no place for: parts, and notes on sections.
    const placed = new Set([...template.sections, ...(layer?.sections || [])].map(sectionKey));
    const waiting = new Set((escalationLayer()?.sections || []).map(sectionKey)); // back as soon as the case is escalated
    const unplaced = [...filled].filter(p => !placed.has(p) && !p.startsWith('escalation-'));
    const lostNotes = [...own].filter(([key, s]) => s.note.trim() && !placed.has(key) && !waiting.has(key)).map(([key]) => key);
    const warnings = [];
    if(unplaced.includes('gaps') && !(preview && layer)) warnings.push('This case has gaps or skipped checks, and this template leaves them out.');
    if(filled.has('gaps') && placed.has('gaps') && own.get('gaps')?.off) warnings.push('This case has gaps or skipped checks, and they are switched off in this record.');
    if(unknown.length) warnings.push(`Unknown placeholder in the template: ${[...new Set(unknown)].join(', ')}`);
    return { text, removed, warnings, unplaced, lostNotes, filled };
}
