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

const templateOf = id => app.templates.get(id)?.item;
const suggestedTemplate = () => OUTCOMES[app.case.outcome || 'inconclusive'].template;
// The user's choice, or the one that fits the outcome.
const currentTemplate = () => templateOf(app.case.template) || templateOf(suggestedTemplate()) || [...app.templates.values()].map(x => x.item).find(t => !t.layer);
const escalationLayer = () => [...app.templates.values()].map(x => x.item).find(t => t.layer === 'escalation');
const exportDefang = () => app.exports.defang ?? app.suite.defang;
const exportFormat = () => app.exports.format || currentTemplate().format;

// The record as text. The escalation goes on top, and the notes under it stay as they are.
function buildRecord() {
    const template = currentTemplate(), unknown = [];
    if(!template) return { text: '', removed: 0, warnings: ['No report template was loaded. Check data/report-templates.js.'], unplaced: [] };
    const layer = app.case.escalate ? escalationLayer() : null;
    const read = t => t.sections.map(s => s.part ? { part: s.part, title: s.title, blocks: PARTS[s.part].build().filter(b => b.text) }
        : { title: s.title, blocks: [{ plain: true, text: fillPlaceholders(s.text, unknown) }] })
        .map(s => s.blocks.length || !t.showEmpty ? s : { ...s, blocks: [{ plain: true, text: 'Nothing recorded.' }] }).filter(s => s.blocks.length);
    const { text, removed } = writeSections([...(layer ? read(layer) : []), ...read(template)], { format: exportFormat(), defang: exportDefang(), redact: app.exports.redact });
    // Parts that hold something and have no place in this template.
    const used = new Set(template.sections.map(s => s.part));
    const unplaced = Object.keys(PARTS).filter(p => !used.has(p) && !p.startsWith('escalation-') && PARTS[p].build().some(b => b.text));
    const warnings = [];
    if(unplaced.includes('gaps')) warnings.push('This case has gaps or skipped checks, and this template leaves them out.');
    if(unknown.length) warnings.push(`Unknown placeholder in the template: ${[...new Set(unknown)].join(', ')}`);
    return { text, removed, warnings, unplaced };
}
