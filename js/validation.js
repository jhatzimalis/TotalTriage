// === JS: Validation ===
// Everything pasted, imported, or read from localStorage goes through here. Cleaners copy known keys only.
const SCHEMA_VERSION = 1;
const LIMITS = {
    backup: 1000000, caseFile: 5000000, custom: 200, steps: 100, answers: 12, text: 1000, short: 120,
    line: 500, long: 20000, code: 200000, entities: 1000, value: 2048, rows: 1000, paste: 200000
};
const ACCENTS = ['blue', 'teal', 'violet', 'amber', 'rose', 'green']; // colors are in the CSS
const SUITE_VALUES = { theme: ['dark', 'light'], accent: ACCENTS, defang: [true, false] };
const CUSTOM_ID = /^custom\.[a-z0-9.-]{1,57}$/;
const isCustomId = id => typeof id === 'string' && CUSTOM_ID.test(id);
const isPlaybookId = id => isCustomId(id) || (typeof id === 'string' && id.length <= 64 && /^[a-z]+\.[a-z0-9-]+$/.test(id) && !id.startsWith('custom.'));
const isTemplateId = id => isCustomId(id) || (typeof id === 'string' && /^[a-z][a-z0-9-]{0,40}$/.test(id));
const isRecipeId = id => isCustomId(id) || (typeof id === 'string' && id.length <= 64 && /^[a-z]+\.[a-z0-9-]+\.[a-z0-9-]+$/.test(id) && !id.startsWith('custom.'));
const isKey = id => typeof id === 'string' && /^[a-z][a-z0-9-]{0,40}$/.test(id); // steps, answers, and actions

// "playbook/step" as { playbook, step }, or null.
function parseStepRef(ref) {
    const [, playbook, step] = typeof ref === 'string' && ref.match(/^([^/]+)\/([^/]+)$/) || [];
    return isPlaybookId(playbook) && isKey(step) ? { playbook, step } : null;
}

// === SHARED: isObject (TotalOSINT b804b65) ===
const isObject = v => typeof v === 'object' && v !== null && !Array.isArray(v);
// === END SHARED ===

// --- Characters ---
const BAD_CHARS = [
    [/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/, 'a control character or line break'],
    [/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/, 'a bidirectional character'],
    [/[\u00ad\u180e\u200b-\u200d\u2060-\u2064\ufeff]/, 'a zero-width or invisible character']
];
const badChar = s => BAD_CHARS.find(([rx]) => rx.test(s))?.[1] || '';
// Shows those characters as visible codes, so text cannot look like something else. Line breaks and tabs of
// multi-line text stay when lines is true.
const showCodes = (s, lines = false) => s.replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
    c => lines && (c === '\n' || c === '\t') ? c : `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const trimSpaces = s => s.replace(/^[ \t]+|[ \t]+$/g, '');
const shown = v => showCodes(String(v).slice(0, 64)); // an ID from outside, in a message

// --- Entity values ---
const refang = s => cleanInput(s).replace(/\(@\)/g, '@').replace(/^h(?:tt|xx)p(s?)(?=:)/i, (x, secure) => secure ? 'https' : 'http');
const HASH_SUBS = { 32: 'MD5', 40: 'SHA-1', 64: 'SHA-256' };
// The one entity a text is, or null. The whole text must be that entity.
function wholeEntity(text) {
    const t = tokenize(text)[0];
    return t && t.start === 0 && t.end === text.length ? { type: t.cat, sub: t.sub, value: t.val } : null;
}
// A clean { type, sub, value }, or null if the value is not exactly one entity of its type.
function cleanEntity(type, raw) {
    if(typeof raw !== 'string' || !raw || raw.length > LIMITS.value || badChar(raw) || raw !== trimSpaces(raw)) return null;
    if(type === 'process' || type === 'file') return { type, sub: '', value: raw };
    const value = refang(raw);
    if(type === 'user') return /^[\p{L}\p{N}._%+'#$@\\ -]{1,256}$/u.test(value) && !['ip', 'hash'].includes(wholeEntity(value)?.type) ? { type, sub: '', value } : null;
    if(type === 'host') return /^[\p{L}\p{N}._-]{1,253}$/u.test(value) && wholeEntity(value)?.type !== 'ip' ? { type, sub: '', value } : null;
    const found = wholeEntity(value);
    return found?.type === type ? found : null;
}

// --- Records from data files and imports ---
// fail(message) throws. field names the place, so a record can be fixed by hand.
function cleanText(v, max, fail, field, required = false) {
    if(v === undefined || v === null || v === '') { if(required) fail(`${field} is missing`); return ''; }
    if(typeof v !== 'string') fail(`${field} must be text`);
    if(v.length > max) fail(`${field} is longer than ${max} characters`);
    if(badChar(v)) fail(`${field} contains ${badChar(v)}`);
    return v;
}
function cleanList(v, fail, field, max = 20, len = LIMITS.text) {
    if(v === undefined) return [];
    if(!Array.isArray(v) || v.length > max) fail(`${field} must be a list of at most ${max}`);
    return v.map((x, i) => cleanText(x, len, fail, `${field} ${i + 1}`, true));
}
function cleanChoices(v, allowed, fail, field) {
    const list = cleanList(v, fail, field, 30, 40);
    list.forEach(x => { if(!Object.hasOwn(allowed, x)) fail(`${field}: "${shown(x)}" is not one of ${Object.keys(allowed).join(', ')}`); });
    return [...new Set(list)];
}

// A place an answer leads to: { kind: 'step' | 'outcome' | 'playbook', id }, or null.
function parseGo(go) {
    if(typeof go !== 'string') return null;
    if(isKey(go)) return { kind: 'step', id: go };
    const [, kind, id] = go.match(/^(outcome|playbook):(.+)$/) || [];
    if(kind === 'outcome' && Object.hasOwn(OUTCOMES, id)) return { kind, id };
    if(kind === 'playbook' && isPlaybookId(id)) return { kind, id };
    return null;
}

function cleanAnswer(a, i, step, fail) {
    if(!isObject(a)) fail(`answers ${i + 1} must be an object`);
    if(!isKey(a.id)) fail(`answers ${i + 1}: id must be lowercase letters, digits, and hyphens`);
    const field = `answer "${a.id}"`;
    const res = { id: a.id, label: cleanText(a.label, 200, fail, `${field} label`, true), go: a.go };
    const go = parseGo(a.go);
    if(!go) fail(`${field} go must be a step, "outcome:" with one of ${Object.keys(OUTCOMES).join(', ')}, or "playbook:" with an ID`);
    if(a.else !== undefined) {
        if(go.kind !== 'playbook' || !parseGo(a.else) || parseGo(a.else).kind === 'playbook') fail(`${field} else is only for a "playbook:" go, and must be a step or an outcome`);
        res.else = a.else;
    }
    if(a.id === 'unknown') res.gap = cleanText(a.gap, LIMITS.text, fail, `${field} gap`, true);
    else if(a.gap !== undefined) fail(`${field} gap is only for the answer "unknown"`);
    if(a.finding !== undefined) res.finding = cleanText(a.finding, LIMITS.text, fail, `${field} finding`);
    if(a.assumption === true) res.assumption = true;
    // "Nothing found" counts only once the log coverage is confirmed.
    if(a.absence === true) {
        if(!step.coverage) fail(`${field} has absence, so the step needs coverage`);
        res.absence = true;
    }
    if(a.urgent !== undefined) res.urgent = cleanChoices(a.urgent, SIGNS, fail, `${field} urgent`);
    return res;
}

function cleanTool(t, i, fail) {
    const field = `tools ${i + 1}`;
    if(!isObject(t) || !['totalhunt', 'totalosint'].includes(t.app)) fail(`${field} app must be totalhunt or totalosint`);
    const res = { app: t.app };
    if(t.app === 'totalhunt') {
        if(!isRecipeId(t.recipe)) fail(`${field} recipe is not a recipe ID`);
        res.recipe = t.recipe;
    }
    return { ...res, label: cleanText(t.label, LIMITS.short, fail, `${field} label`), use: cleanChoices(t.use, ENTITY_TYPES, fail, `${field} use`), lookFor: cleanText(t.lookFor, LIMITS.text, fail, `${field} lookFor`, true) };
}

function cleanStep(s, fail) {
    if(!isObject(s)) fail('it must be an object');
    if(![1, 2, 3].includes(s.level)) fail('level must be 1, 2, or 3');
    const res = { level: s.level, ask: cleanText(s.ask, 300, fail, 'ask', true) };
    res.title = cleanText(s.title, LIMITS.short, fail, 'title') || res.ask.slice(0, LIMITS.short);
    res.why = cleanText(s.why, LIMITS.text, fail, 'why', true);
    ['how', 'traps', 'vendor'].forEach(k => { if(s[k] !== undefined) res[k] = cleanList(s[k], fail, k); });
    if(s.fields !== undefined) res.fields = cleanChoices(s.fields, FIELDS, fail, 'fields');
    if(s.tools !== undefined) {
        if(!Array.isArray(s.tools) || s.tools.length > 10) fail('tools must be a list of at most 10');
        res.tools = s.tools.map((t, i) => cleanTool(t, i, fail));
    }
    if(s.sameAs !== undefined) {
        if(!parseStepRef(s.sameAs)) fail('sameAs must be a playbook ID, a slash, and a step');
        res.sameAs = s.sameAs;
    }
    if(s.record === false) res.record = false; // a step about method: it is a finding only if evidence was written
    if(s.coverage !== undefined) res.coverage = cleanText(s.coverage, 300, fail, 'coverage', true);
    if(!Array.isArray(s.answers) || s.answers.length < 2 || s.answers.length > LIMITS.answers) fail(`answers must be a list of 2 to ${LIMITS.answers}`);
    res.answers = s.answers.map((a, i) => cleanAnswer(a, i, res, fail));
    if(new Set(res.answers.map(a => a.id)).size !== res.answers.length) fail('answers: an id is repeated');
    if(!res.answers.some(a => a.id === 'unknown')) fail('answers: every question needs a "Can\'t tell" answer with the id "unknown"');
    return res;
}

function cleanActions(v, seen, fail, field) {
    if(v === undefined) return [];
    if(!Array.isArray(v) || v.length > 20) fail(`${field} must be a list of at most 20`);
    return v.map((a, i) => {
        if(!isObject(a) || !isKey(a.id)) fail(`${field} ${i + 1}: id must be lowercase letters, digits, and hyphens`);
        if(seen.has(a.id)) fail(`${field}: the id "${a.id}" is repeated in this playbook`);
        seen.add(a.id);
        const res = { id: a.id, text: cleanText(a.text, LIMITS.text, fail, `${field} "${a.id}" text`, true) };
        if(a.note !== undefined) res.note = cleanText(a.note, LIMITS.text, fail, `${field} "${a.id}" note`); // advice: on the page, not in a record
        if(a.destroys !== undefined) res.destroys = cleanText(a.destroys, 300, fail, `${field} "${a.id}" destroys`, true);
        return res;
    });
}

// Every step an answer can lead to inside the playbook. A "playbook:" answer counts its "else" step too.
const stepTargets = step => step.answers.flatMap(a => [a.go, a.else]).map(parseGo).filter(g => g?.kind === 'step').map(g => g.id);
const leavesPlaybook = step => step.answers.some(a => parseGo(a.go).kind === 'outcome' || (a.else ? parseGo(a.else).kind === 'outcome' : parseGo(a.go).kind === 'playbook'));

// The rules that need the whole tree: no dead ends, no steps that are never reached, and no loop without a way out.
function checkGraph(pb, fail) {
    const ids = Object.keys(pb.steps);
    if(!ids.includes(pb.start)) fail(`start names a step that does not exist: "${shown(pb.start)}"`);
    ids.forEach(id => stepTargets(pb.steps[id]).forEach(t => { if(!ids.includes(t)) fail(`step "${id}": go names a step that does not exist: "${t}"`); }));
    const reached = new Set([pb.start]);
    reached.forEach(id => stepTargets(pb.steps[id]).forEach(t => reached.add(t)));
    const lost = ids.find(id => !reached.has(id));
    if(lost) fail(`step "${lost}": no answer leads to it`);
    const ends = new Set(ids.filter(id => leavesPlaybook(pb.steps[id])));
    for(let size = -1; size !== ends.size;) { size = ends.size; ids.forEach(id => { if(stepTargets(pb.steps[id]).some(t => ends.has(t))) ends.add(id); }); }
    const stuck = ids.find(id => !ends.has(id));
    if(stuck) fail(`step "${stuck}": its paths never end in an outcome or another playbook`);
}

// Returns a clean copy of a playbook, or throws an Error that names the playbook, the step, and the field.
function cleanPlaybook(raw) {
    const name = isObject(raw) && typeof raw.id === 'string' ? shown(raw.id) : '(no id)';
    const fail = msg => { throw new Error(`Playbook "${name}": ${msg}`); };
    if(!isObject(raw)) fail('it must be an object');
    if(!isPlaybookId(raw.id)) fail('id must be area.subject, or custom. followed by lowercase letters, digits, dots, and hyphens (64 at most)');
    const res = { id: raw.id, title: cleanText(raw.title, LIMITS.short, fail, 'title', true), about: cleanText(raw.about, LIMITS.text, fail, 'about') };
    if(!isCustomId(raw.id)) {
        res.version = raw.version;
        if(!Number.isInteger(raw.version) || raw.version < 1) fail('version must be a whole number');
        res.reviewed = cleanText(raw.reviewed, 10, fail, 'reviewed', true);
        if(!/^\d{4}-\d{2}-\d{2}$/.test(res.reviewed)) fail('reviewed must be a date');
    }
    if(raw.match !== undefined && !isObject(raw.match)) fail('match must be an object');
    res.match = { words: cleanList(raw.match?.words, fail, 'match.words', 40, 60), entities: cleanChoices(raw.match?.entities, ENTITY_TYPES, fail, 'match.entities') };
    res.sources = cleanList(raw.sources, fail, 'sources', 30, 500);
    if(!res.sources.every(u => /^https:\/\//.test(u) && urlHost(u))) fail('sources must be https addresses');

    if(!isObject(raw.steps)) fail('steps must be an object');
    const ids = Object.keys(raw.steps);
    if(!ids.length || ids.length > LIMITS.steps) fail(`steps must hold 1 to ${LIMITS.steps} steps`);
    res.start = typeof raw.start === 'string' ? raw.start : '';
    res.steps = {};
    ids.forEach(id => {
        if(!isKey(id)) fail(`step "${shown(id)}": the name must be lowercase letters, digits, and hyphens`);
        res.steps[id] = cleanStep(raw.steps[id], msg => fail(`step "${id}": ${msg}`));
    });
    checkGraph(res, fail);

    const seen = new Set();
    if(raw.containment !== undefined) {
        if(!isObject(raw.containment)) fail('containment must be an object');
        res.containment = { preserve: cleanActions(raw.containment.preserve, seen, fail, 'containment.preserve'), contain: cleanActions(raw.containment.contain, seen, fail, 'containment.contain') };
    }
    if(!isObject(raw.outcomes)) fail('outcomes must be an object');
    Object.keys(raw.outcomes).forEach(id => { if(!Object.hasOwn(OUTCOMES, id)) fail(`outcomes: "${shown(id)}" is not one of ${Object.keys(OUTCOMES).join(', ')}`); });
    res.outcomes = {};
    // The user can choose any outcome at any time, so each one must say which checks it rests on.
    Object.keys(OUTCOMES).forEach(id => {
        const o = raw.outcomes[id];
        if(!isObject(o)) fail(`outcomes.${id} is missing`);
        const cleanNeeds = (v, field) => {
            const needs = cleanList(v, fail, field, LIMITS.steps, 41);
            if(!needs.length) fail(`${field} must list at least one step`);
            needs.forEach(s => { if(!Object.hasOwn(res.steps, s)) fail(`${field} names a step that does not exist: "${shown(s)}"`); });
            return [...new Set(needs)];
        };
        res.outcomes[id] = { needs: cleanNeeds(o.needs, `outcomes.${id}.needs`) };
        if(o.branches !== undefined) {
            if(!Array.isArray(o.branches) || o.branches.length > 10) fail(`outcomes.${id}.branches must be a list of at most 10`);
            res.outcomes[id].branches = o.branches.map((b, i) => {
                const field = `outcomes.${id}.branches ${i + 1}`;
                if(!isObject(b) || !isKey(b.step) || !Object.hasOwn(res.steps, b.step)) fail(`${field}: step names a step that does not exist`);
                return { step: b.step, needs: cleanNeeds(b.needs, `${field} needs`) };
            });
        }
        res.outcomes[id].actions = cleanActions(o.actions, seen, fail, `outcomes.${id}.actions`);
    });
    return res;
}

// The built-in templates a custom one can take the place of.
const REPLACEABLE = [...Object.values(OUTCOMES).map(o => o.template), 'escalation'];
// A report template: an ordered list of sections, each a part of the record or the user's own text.
function cleanReportTemplate(raw) {
    const name = isObject(raw) && typeof raw.id === 'string' ? shown(raw.id) : '(no id)';
    const fail = msg => { throw new Error(`Report template "${name}": ${msg}`); };
    if(!isObject(raw)) fail('it must be an object');
    if(!isTemplateId(raw.id)) fail('id must be custom. followed by lowercase letters, digits, dots, and hyphens (64 at most)');
    const res = { id: raw.id, name: cleanText(raw.name, LIMITS.short, fail, 'name', true) };
    if(raw.layer !== undefined) { if(raw.layer !== 'escalation') fail('layer can only be "escalation"'); res.layer = raw.layer; }
    if(raw.replaces !== undefined) {
        if(!isCustomId(raw.id)) fail('replaces is only for custom templates');
        if(!REPLACEABLE.includes(raw.replaces)) fail(`replaces must be one of ${REPLACEABLE.join(', ')}`);
        if((raw.replaces === 'escalation') !== (res.layer === 'escalation')) fail('replaces "escalation" goes with layer "escalation", and only with it');
        res.replaces = raw.replaces;
    }
    res.format = raw.format === undefined ? 'markdown' : raw.format;
    if(!['markdown', 'text'].includes(res.format)) fail('format must be markdown or text');
    if(raw.showEmpty === true) res.showEmpty = true;
    if(!Array.isArray(raw.sections) || !raw.sections.length || raw.sections.length > 40) fail('sections must be a list of 1 to 40');
    res.sections = raw.sections.map((s, i) => {
        const field = `section ${i + 1}`;
        if(!isObject(s) || (s.part === undefined) === (s.text === undefined)) fail(`${field} must have either part or text`);
        const title = cleanText(s.title, LIMITS.short, fail, `${field} title`);
        if(s.part !== undefined) {
            if(!Object.hasOwn(PARTS, s.part)) fail(`${field}: "${shown(s.part)}" is not a part of the record`);
            return { part: s.part, title: title || PARTS[s.part].title };
        }
        if(typeof s.text !== 'string' || !s.text || s.text.length > 4000) fail(`${field} text must be 1 to 4000 characters`);
        if(badChar(s.text.replace(/\n/g, ''))) fail(`${field} text contains ${badChar(s.text.replace(/\n/g, ''))}`);
        return { text: s.text, ...(title && { title }) };
    });
    return res;
}

// --- Other backup keys ---
// Each reports problems to fail(message): an import shows them, loading skips the bad value.
function cleanFavorites(v, fail) {
    if(v === undefined || v === null) return undefined;
    if(!Array.isArray(v)) { fail('favorites must be a list'); return undefined; }
    if(!v.every(isPlaybookId)) fail('favorites holds an ID that is not valid');
    return [...new Set(v.filter(isPlaybookId))].slice(0, 500);
}
function pickAllowed(v, allowed, label, fail) {
    if(v === undefined || v === null) return {};
    if(!isObject(v)) { fail(`${label} must be an object`); return {}; }
    const res = {};
    Object.keys(allowed).forEach(key => {
        if(v[key] === undefined) return;
        if(allowed[key].includes(v[key])) res[key] = v[key];
        else fail(`${label} "${key}" has an invalid value`);
    });
    return res;
}
// Addresses of the other apps are checked again each time one is opened (siblingUrl).
function cleanSettings(v, fail) {
    const res = pickAllowed(v, { teach: [true, false], unbackedCustom: [true, false] }, 'settings', fail);
    ['huntUrl', 'osintUrl'].forEach(key => {
        const url = isObject(v) ? v[key] : undefined;
        if(url === undefined || url === null) return;
        if(typeof url === 'string' && url.length <= 500 && !badChar(url)) res[key] = url;
        else fail(`settings "${key}" has an invalid value`);
    });
    return res;
}
const cleanSuite = (v, fail) => pickAllowed(v, SUITE_VALUES, 'suite', fail);
