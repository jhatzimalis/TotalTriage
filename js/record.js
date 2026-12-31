// === JS: Case Record ===
// The record is data: each part returns blocks { label, text, code }. A template chooses the parts and their order.
// Every text goes through safeText and an escape on its way out, whatever the template.
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?Z?$/;
const isTime = v => typeof v === 'string' && TIME.test(v) && !isNaN(Date.parse(v.replace(/Z?$/, 'Z')));
const showTime = v => isTime(v) ? `${v.slice(0, 16).replace('T', ' ')} UTC` : '';
const joinWords = (list, last = 'and') => list.length > 1 ? `${list.slice(0, -1).join(', ')} ${last} ${list[list.length - 1]}` : list[0] || '';
const upperFirst = s => s ? s[0].toUpperCase() + s.slice(1) : s;
const sentence = s => !s ? '' : /[.!?…]$/.test(s) ? s : `${s}.`;

const entitiesOf = (...types) => [...app.case.entities.values()].filter(e => !types.length || types.includes(e.type));
const namesOf = (list, max = 10) => list.length > max ? `${list.slice(0, max).map(e => e.value).join(', ')} and ${list.length - max} more` : joinWords(list.map(e => e.value));
const INDICATORS = ['ip', 'domain', 'hash', 'email', 'cve'];

// Used while the Summary field is empty.
function autoSummary() {
    const c = app.case, parts = [];
    if(c.outcome) parts.push(`${OUTCOMES[c.outcome].label}${c.confidence ? ` (confidence: ${c.confidence})` : ''}.`);
    if(field('alertTitle')) parts.push(`The alert "${field('alertTitle').trim()}"${field('alertSource') ? ` from ${field('alertSource').trim()}` : ''}${field('alertTime') ? ` is about an event at ${showTime(field('alertTime'))}` : ' was investigated'}.`);
    if(field('statement').trim()) parts.push(sentence(upperFirst(field('statement').trim())));
    const users = entitiesOf('user'), hosts = entitiesOf('host');
    if(users.length || hosts.length) parts.push(`Involved: ${[users.length && `${users.length > 1 ? 'users' : 'user'} ${namesOf(users, 5)}`, hosts.length && `${hosts.length > 1 ? 'hosts' : 'host'} ${namesOf(hosts, 5)}`].filter(Boolean).join('; ')}.`);
    const lead = { malicious: 'impact', benign: 'businessReason', 'false-positive': 'whyMatched', inconclusive: 'missing' }[c.outcome];
    if(lead && field(lead).trim()) parts.push(`${FIELDS[lead].label}: ${sentence(field(lead).trim())}`);
    return parts.join(' ');
}

const fieldBlocks = (...ids) => ids.filter(id => field(id).trim()).map(id => ({
    label: FIELDS[id].label.replace(/ \(UTC\)$|…$/, ''), text: FIELDS[id].type === 'time' ? showTime(field(id)) : field(id).trim(), code: FIELDS[id].type === 'code'
}));

// What the user took over from an AI answer. It is an assumption until they confirmed it with evidence.
const aiBlocks = confirmed => app.case.aiStatements.filter(s => s.confirmed === confirmed).map(s => confirmed
    ? { label: 'Suggested by an AI tool, confirmed', text: `${s.text}\nEvidence: ${s.evidence.trim()}` } : { label: 'From an AI tool, not verified', text: s.text });

function answerBlocks(assumed) {
    return allAnswers().filter(({ given, step, answer, missing }) => missing ? !assumed : answer.id !== 'unknown' && !(answer.absence && !given.covered) && (given.basis === 'assumed') === assumed && (step.record !== false || given.evidence.trim()))
        .map(({ given, step, answer, missing }) => {
            if(missing) return { label: given.playbook, text: `Step "${given.step}", answer "${given.answer}". This playbook is not in this copy of TotalTriage.${given.evidence ? `\nEvidence: ${given.evidence}` : ''}` };
            const lines = [answer.finding || `${step.ask} ${answer.label}`];
            if(answer.absence) lines.push(`Search confirmed: ${lowerFirst(step.coverage)}.`);
            if(given.basis === 'told') lines.push(`Source: ${given.evidence.trim() || 'reported by a person who is not named here'}`);
            else if(given.evidence.trim()) lines.push(`${assumed ? 'Reason' : 'Evidence'}: ${given.evidence.trim()}`);
            else if(!assumed) lines.push('Evidence: not written down');
            return { label: step.title, text: lines.join('\n') };
        });
}

// Suggested and own actions with a status, oldest first.
function actionBlocks(status) {
    const c = app.case;
    const list = [...[...c.actions].map(([key, a]) => ({ ...a, text: findAction(key)?.text || `Action ${key}` })), ...c.ownActions].filter(a => a.status === status);
    return list.sort((a, b) => a.at.localeCompare(b.at)).map(a => ({ label: status === 'done' ? showTime(a.at) : '', text: a.text }));
}

function timelineRows() {
    const rows = app.case.timeline.map(x => ({ ...x }));
    if(isTime(field('alertTime'))) rows.push({ at: field('alertTime'), text: `Event that raised the alert${field('alertTitle') ? `: ${field('alertTitle').trim()}` : ''}`, recorded: '' });
    return rows.sort((a, b) => a.at.localeCompare(b.at));
}

const PARTS = {
    summary: { title: 'Summary', build: () => [{ plain: true, text: field('summary').trim() || autoSummary() }] },
    outcome: { title: 'Conclusion', build: () => {
        const c = app.case, signs = activeSigns();
        return [
            { label: 'Outcome', text: c.outcome ? OUTCOMES[c.outcome].label : 'Open, the investigation is not finished' },
            c.confidence && { label: 'Confidence', text: CONFIDENCE[c.confidence] },
            ...fieldBlocks('reasoning'),
            signs.length && { label: 'Urgent signs', text: upperFirst(joinWords(signs.map(s => SIGNS[s].short))) },
            field('opposite').trim() && { label: 'If this conclusion were wrong, we would see', text: `${field('opposite').trim()}\nChecked: ${TESTED[c.tested] ? lowerFirst(TESTED[c.tested]) : 'no'}` }
        ].filter(Boolean);
    } },
    impact: { title: 'Impact and scope', build: () => fieldBlocks('impact', 'scope') },
    authorization: { title: 'Business reason', build: () => fieldBlocks('businessReason', 'confirmedBy', 'confirmedAt') },
    tuning: { title: 'Why the rule matched, and tuning', build: () => fieldBlocks('whyMatched', 'tuning') },
    missing: { title: 'What is missing, and next review', build: () => fieldBlocks('missing', 'whoHas', 'monitor', 'nextReview') },
    alert: { title: 'Alert details', build: () => fieldBlocks('alertTitle', 'alertSource', 'alertTime', 'behavior', 'logic', 'statement', 'ifMalicious', 'ifBenign', 'rawEvent') },
    entities: { title: 'Entities', build: () => Object.keys(ENTITY_TYPES).flatMap(type => entitiesOf(type)).map(e => ({
        label: e.sub || ENTITY_TYPES[e.type], text: `${e.value} (${[e.verdict !== 'Untriaged' && `verdict: ${e.verdict}`, e.verdict === 'Untriaged' && 'no verdict', e.role && `role: ${ROLES[e.role].toLowerCase()}`].filter(Boolean).join(', ')})${e.note.trim() ? `\n${e.note.trim()}` : ''}` })) },
    timeline: { title: 'Timeline (UTC)', build: () => timelineRows().map(x => ({ label: showTime(x.at), text: `${x.text}${x.recorded ? ` (recorded ${showTime(x.recorded)})` : ''}` })) },
    findings: { title: 'Findings', build: () => [...answerBlocks(false), ...aiBlocks(true)] },
    assumptions: { title: 'Assumptions', build: () => [...answerBlocks(true), ...aiBlocks(false)] },
    gaps: { title: 'Gaps and skipped checks', build: () => {
        const gaps = caseGaps(), texts = gaps.filter(g => g.kind === 'text');
        return [...gaps.filter(g => g.kind !== 'text').map(g => ({ label: g.label, text: `${g.text}${g.note ? `\n${g.note}` : ''}` })),
            ...(texts.length ? [{ label: 'Not written down', text: texts.map(g => g.text).join(', ') }] : [])];
    } },
    actions: { title: 'Actions taken', build: () => actionBlocks('done') },
    'open-actions': { title: 'Still open', build: () => actionBlocks('todo') },
    recommendations: { title: 'Recommendations', build: () => field('recommendations').split('\n').map(s => s.trim().replace(/^[-*] +/, '')).filter(Boolean).map(text => ({ text })) },
    notes: { title: 'Notes', build: () => field('notes').trim() ? [{ plain: true, text: field('notes').trim() }] : [] },
    'escalation-summary': { title: 'Escalation summary', build: () => {
        const signs = activeSigns(), c = app.case;
        return [{ plain: true, text: [signs.length ? `Escalated because of: ${joinWords(signs.map(s => SIGNS[s].short))}.` : 'Escalated for a decision or support.',
            c.outcome ? '' : 'The investigation is still open.', field('summary').trim() || autoSummary()].filter(Boolean).join(' ') }];
    } },
    // Who, what, when, evidence, actions taken, and what is needed, so the reader can act without the notes.
    'escalation-intelligence': { title: 'Actionable intelligence', build: () => {
        const times = timelineRows().map(x => x.at), done = actionBlocks('done'), todo = actionBlocks('todo');
        const who = [['Actor', entitiesOf().filter(e => e.role === 'actor')], ['Users', entitiesOf('user')], ['Hosts', entitiesOf('host')]].filter(([, l]) => l.length).map(([label, l]) => `${label}: ${namesOf(l)}`);
        const bad = entitiesOf(...INDICATORS).filter(e => ['Malicious', 'Suspicious'].includes(e.verdict));
        // With a written reason, only what makes it urgent is added. The rest is in the notes below, and would bury it here.
        const why = field('reasoning').trim();
        const evidence = allAnswers().filter(({ given, answer }) => answer && answer.id !== 'unknown' && given.basis === 'seen' && given.evidence.trim() && (!why || answer.urgent?.length)).map(({ given, step }) => `${withColon(step.title)} ${given.evidence.trim()}`);
        return [
            { label: 'What I need', text: field('escalationNeed').trim() || 'Not written down' },
            field('escalationFrom').trim() && { label: 'From whom, and by when', text: field('escalationFrom').trim() },
            who.length && { label: 'Who', text: who.join('\n') },
            { label: 'What', text: field('statement').trim() || field('alertTitle').trim() || 'Not written down' },
            times.length && { label: 'When', text: times.length > 1 ? `${showTime(times[0])} to ${showTime(times[times.length - 1])}` : showTime(times[0]) },
            bad.length && { label: 'Indicators', text: bad.map(e => `${e.value} (${e.verdict.toLowerCase()})`).join('\n') },
            { label: 'Evidence', text: [why, ...evidence].filter(Boolean).join('\n') || 'Not written down' },
            { label: 'Actions taken', text: done.length ? done.map(b => `${b.label}: ${b.text}`).join('\n') : 'None recorded' },
            todo.length && { label: 'Still open', text: todo.map(b => b.text).join('\n') }
        ].filter(Boolean);
    } }
};

// === JS: Export Safety ===
// === SHARED: defangText (TotalOSINT b804b65) ===
function defangText(text) {
    let out = '', pos = 0;
    tokenize(text).forEach(t => {
        if(t.start < pos) return; // inside the previous one
        out += text.slice(pos, t.start) + defang(cleanInput(text.slice(t.start, t.end)));
        pos = t.end;
    });
    return out + text.slice(pos);
}
// === END SHARED ===

// Secrets in log lines, command lines, and URLs. Best effort: a secret without one of these signs is not found.
const REMOVED = '[REMOVED]';
const VALUE = String.raw`(?:"[^"\n]*"|'[^'\n]*'|[^\s&"',;]+)`;
const SECRETS = [
    [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, () => REMOVED],
    [/\b((?:set-)?cookie|(?:proxy-)?authorization)(["']?\s*:\s*)[^\r\n]+/gi, (m, k, sep) => `${k}${sep}${REMOVED}`],
    [/\beyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?/g, () => REMOVED],
    [/\b(Bearer)\s+(?=[\w.~+\/=-]*\d)[\w.~+\/=-]{16,}/gi, (m, k) => `${k} ${REMOVED}`],
    [/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_\w{30,}\b|\bxox[abprs]-[\w-]{10,}/g, () => REMOVED],
    [/(h(?:tt|xx)ps?(?::\/\/|\[:\/\/\]|\[:\]\/\/))[^\s\/@]+(@|\[@\])/gi, (m, scheme, at) => `${scheme}REMOVED${at}`],
    [/\b(net1?(?:\.exe)?\s+user\s+[^\s\/]+\s+)(?!\/|\[REMOVED\])\S+/gi, (m, k) => k + REMOVED],
    [new RegExp(String.raw`((?:^|\s)(?:--?(?:password|passwd|pwd|pass|token|secret|api-?key)[\s=:]|\/p(?:ass(?:word)?)?:)\s*)(?!\[REMOVED\])${VALUE}`, 'gim'), (m, k) => k + REMOVED],
    [new RegExp(String.raw`((?:pass(?:word|wd|phrase)?|pwd|secret|credential|api[_-]?key|access[_-]?key|account[_-]?key|token|sessionid|session[_-]id)["']?\s*(?:=|:(?!\/\/))\s*)(?!\[REMOVED\])${VALUE}`, 'gi'), (m, k) => k + REMOVED],
    [new RegExp(String.raw`([?&](?:sig|code|key|auth)=)(?!\[REMOVED\])${VALUE}`, 'gi'), (m, k) => k + REMOVED]
];
function redactSecrets(text) {
    let count = 0;
    SECRETS.forEach(([rx, replace]) => { text = text.replace(rx, (...args) => { const res = replace(...args); if(res !== args[0]) count++; return res; }); });
    return { text, count };
}

// --- Markdown ---
// Text that cannot become a heading, link, image, table, or HTML. Anything a site might turn into a link by itself
// (indicators, addresses, mail names) goes into a code span that the text cannot close.
const LINKABLE = /\S*(?:[a-z][a-z0-9+.-]*:\/\/|www\.|@)\S*/gi;
const longestRun = s => Math.max(0, ...(s.match(/`+/g) || []).map(x => x.length));
function codeSpan(s) {
    const fence = '`'.repeat(longestRun(s) + 1);
    const pad = /^`|`$|^ .* $/.test(s) ? ' ' : '';
    return `${fence}${pad}${s}${pad}${fence}`;
}
const escapeMarkdown = s => s.replace(/[\\`*<>|[\]~]/g, '\\$&').replace(/(?<![\p{L}\p{N}])_|_(?![\p{L}\p{N}])/gu, '\\_').replace(/&(?=#?\w+;)/g, '\\&');
const escapeLineStart = s => s.replace(/^([-+=#])/, '\\$1').replace(/^(\d{1,9})([.)])/, '$1\\$2');
function markdownLine(line, defanged) {
    const parts = []; // { code, text }
    const add = (code, text) => {
        if(!text) return;
        const last = parts[parts.length - 1];
        // Two code spans side by side would share their backticks.
        if(last && last.code && code) last.text += text; else parts.push({ code, text });
    };
    const addText = text => {
        let pos = 0;
        for(const m of text.matchAll(LINKABLE)) { add(false, text.slice(pos, m.index)); add(true, m[0]); pos = m.index + m[0].length; }
        add(false, text.slice(pos));
    };
    let pos = 0;
    tokenize(line).forEach(t => {
        if(t.start < pos) return;
        addText(line.slice(pos, t.start));
        const raw = line.slice(t.start, t.end);
        add(true, defanged ? defang(cleanInput(raw)) : raw);
        pos = t.end;
    });
    addText(line.slice(pos));
    return parts.map(p => p.code ? codeSpan(p.text) : escapeMarkdown(p.text)).join('');
}

const withColon = label => /[?!:]$/.test(label) ? label : `${label}:`;
const linesOf = text => text.split('\n').map(s => s.trim()).filter(Boolean);
const WRITERS = {
    markdown: {
        heading: title => `## ${markdownLine(title, true)}`,
        text: (s, defanged) => linesOf(s).map(l => escapeLineStart(markdownLine(l, defanged))).join('  \n'),
        block: (b, defanged) => {
            const label = b.label ? `**${markdownLine(withColon(b.label), defanged)}** ` : '';
            if(b.code) {
                const body = defanged ? defangText(b.text) : b.text;
                const fence = '`'.repeat(Math.max(3, longestRun(body) + 1));
                return `\n${label.trim()}\n\n${fence}text\n${body}\n${fence}\n`;
            }
            const lines = linesOf(b.text).map(l => markdownLine(l, defanged));
            return `- ${label}${[label ? lines[0] : escapeLineStart(lines[0] || ''), ...lines.slice(1).map(escapeLineStart)].join('  \n  ')}`;
        }
    },
    // Lines after the first are indented, so text from a log cannot pose as a section of the record.
    text: {
        heading: title => `${title}\n${'-'.repeat(Math.min(title.length, 60))}`,
        text: (s, defanged) => linesOf(defanged ? defangText(s) : s).join('\n'),
        block: (b, defanged) => {
            const body = defanged ? defangText(b.text) : b.text;
            if(b.code) return `- ${withColon(b.label)}\n${body.split('\n').map(l => `    | ${l}`).join('\n')}`;
            return `- ${b.label ? `${withColon(b.label)} ` : ''}${linesOf(body).join('\n    ')}`;
        }
    }
};

// Writes sections [{ title, blocks }] in one format. Returns the text and how many secrets were removed.
function writeSections(sections, { format, defang: defanged, redact }) {
    const writer = WRITERS[format];
    let removed = 0;
    const safe = s => {
        let text = String(s).replace(/\r\n?/g, '\n');
        if(redact) { const r = redactSecrets(text); text = r.text; removed += r.count; }
        return showCodes(text, true);
    };
    const text = sections.map(({ title, blocks }) => {
        // A plain block after another one starts a new paragraph, so it does not become part of a list item.
        const body = blocks.map((b, i) => b.plain ? `${i ? '\n' : ''}${writer.text(safe(b.text), defanged)}` : writer.block({ ...b, label: b.label && safe(b.label), text: safe(b.text) }, defanged)).join('\n').replace(/\n{3,}(?=\*\*|```)/g, '\n\n').trim();
        return [title && writer.heading(safe(title)), body].filter(Boolean).join('\n\n');
    }).filter(Boolean).join('\n\n');
    return { text: `${text}\n`, removed };
}
