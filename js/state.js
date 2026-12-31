// === JS: App State ===
// Every file in data/ that index.html loads. A file that did not load is reported by name.
const DATA_FILES = [
    'playbook-generic-alert', 'playbook-identity-suspicious-signin', 'playbook-email-phishing', 'playbook-email-bec',
    'playbook-endpoint-malware', 'playbook-endpoint-suspicious-process', 'playbook-endpoint-ransomware',
    'report-templates', 'example-case', 'defaults'
];
const START_PLAYBOOK = 'generic.alert';

const LEVELS = { 1: 'Triage', 2: 'Investigate', 3: 'Deep dive' };
const OUTCOMES = {
    malicious: { label: 'True positive, malicious', hint: 'An attack or a real violation, also if it was blocked.', template: 'tp-malicious', fields: ['impact', 'scope'] },
    benign: { label: 'True positive, benign', hint: 'The rule was right, and the activity is authorized.', template: 'tp-benign', fields: ['businessReason', 'confirmedBy', 'confirmedAt'] },
    'false-positive': { label: 'False positive', hint: 'The rule matched something it should not.', template: 'false-positive', fields: ['whyMatched', 'tuning'] },
    inconclusive: { label: 'Inconclusive', hint: 'The evidence does not decide it.', template: 'undetermined', fields: ['missing', 'whoHas', 'monitor', 'nextReview'] }
};
const CONFIDENCE = { low: 'Low', medium: 'Medium', high: 'High' };
// How the user knows an answer. Facts and assumptions are kept apart in the record.
const BASIS = { seen: 'I saw it in the data', told: 'Someone told me', assumed: 'I assume it' };
const TESTED = { yes: 'Yes, and it was not there', found: 'Yes, and some of it was there', no: 'Not checked', unknown: "Can't tell" };
const ACTION_STATUS = { done: 'Done', todo: 'To do', na: 'Not needed' };
// Things that interrupt from any step.
const SIGNS = {
    active: { label: 'Attacker active now', short: 'active attacker' },
    ransomware: { label: 'Ransomware signs', short: 'ransomware signs' },
    privileged: { label: 'Privileged account or critical system', short: 'privileged account or critical system' },
    sensitive: { label: 'Sensitive data accessed', short: 'sensitive data accessed' }
};
// The free text of a case. type: line, long, code (raw log text), time (UTC), entities (a pointer to the list).
const FIELDS = {
    alertTitle: { label: 'Alert title', type: 'line' },
    alertSource: { label: 'Product and rule', type: 'line' },
    alertTime: { label: 'Event time (UTC)', type: 'time' },
    behavior: { label: 'What the rule is meant to catch', type: 'long' },
    logic: { label: 'What exactly matched', type: 'long', hint: 'Fields, threshold, time window, and exclusions.' },
    rawEvent: { label: 'Raw event', type: 'code' },
    entities: { label: 'Entities', type: 'entities' },
    statement: { label: 'The rule fired because…', type: 'long', hint: 'X did Y to Z at T.' },
    ifMalicious: { label: 'If malicious, we should also see', type: 'long' },
    ifBenign: { label: 'If harmless, we should see', type: 'long' },
    reasoning: { label: 'Why this conclusion', type: 'long', hint: 'The two or three facts that decide it.' },
    opposite: { label: 'What would we see if this conclusion were wrong?', type: 'long' },
    impact: { label: 'Impact', type: 'long', hint: 'Also write it down when there was none, for example "Blocked, no impact".' },
    scope: { label: 'Scope', type: 'long', hint: 'Which users, hosts, and data are affected.' },
    businessReason: { label: 'Business reason', type: 'long' },
    confirmedBy: { label: 'Confirmed by', type: 'line', hint: 'Name or team, and how you reached them.' },
    confirmedAt: { label: 'Confirmed at (UTC)', type: 'time' },
    whyMatched: { label: 'Why the rule matched', type: 'long' },
    tuning: { label: 'Tuning suggestion', type: 'long', hint: 'As narrow as possible, so that the bad case is still caught.' },
    missing: { label: 'What is missing', type: 'long' },
    whoHas: { label: 'Who can provide it', type: 'line' },
    monitor: { label: 'What to monitor', type: 'long' },
    nextReview: { label: 'Look again at (UTC)', type: 'time' },
    summary: { label: 'Summary', type: 'long', hint: 'Leave it empty to use a summary built from the case.' },
    recommendations: { label: 'Recommendations', type: 'long', hint: 'One per line.' },
    notes: { label: 'Notes', type: 'long' },
    escalationNeed: { label: 'What I need', type: 'long', hint: 'A decision, access, data, or an action.' },
    escalationFrom: { label: 'From whom, and by when', type: 'line' }
};
const ENTITY_TYPES = { user: 'User', host: 'Host', ip: 'IP address', domain: 'Domain or URL', hash: 'Hash', email: 'Email', cve: 'CVE', process: 'Process', file: 'File' };
const VERDICTS = ['Untriaged', 'Malicious', 'Suspicious', 'Low-Suspicion', 'Clean', 'Unknown']; // as TotalOSINT spells them
const ROLES = { actor: 'Actor', target: 'Target', related: 'Related' };

// What the AI page holds, in memory only. A new case keeps the environment and the names to hide.
const newAi = (old = {}) => ({
    stage: 'analyze', environment: old.environment || '', names: old.names || '',
    results: '', answer: '', statement: '', hide: true, redact: true, keepBad: false, fence: '',
    keys: new Map(), labels: new Map(), // value key -> label, and label -> { value, kind, about }. Labels never change in a case
    sent: ''                             // the text that was last copied, to look up what an answer quotes
});

// Case data. It is held in memory only, and leaves it through Save case or a copied record.
const newCase = () => ({
    playbook: '', trail: [], step: '',
    answers: new Map(),    // 'playbook/step' -> { playbook, step, answer, basis, evidence, covered, at }
    fields: new Map(),     // FIELDS id -> text
    entities: new Map(),   // 'type\nvalue' -> { type, sub, value, verdict, role, note }
    timeline: [],          // { at, text, recorded }
    actions: new Map(),    // 'playbook/action' -> { status, at }
    ownActions: [],        // { text, status, at }
    signs: new Map(),      // SIGNS id -> true or false, when the user set it by hand
    outcome: '', confidence: '', tested: '', template: '', escalate: false,
    aiStatements: [],      // { text, confirmed, evidence, at }: taken over from an AI answer
    sections: new Map(),   // record section -> { off, note }, for this case only (keys: sectionKey in js/templates.js)
    started: new Date().toISOString()
});

const app = {
    playbooks: new Map(),  // every playbook this copy has, by ID: { item, source, custom }
    templates: new Map(),  // the same for report templates
    customPlaybooks: [],   // the ones saved in this browser
    customReportTemplates: [],
    favorites: [],
    settings: { teach: true, unbackedCustom: false },
    suite: { theme: 'dark', accent: 'blue', defang: true },
    view: 'start',         // start, intake, step, checklist, conclude, record, ai, template
    tab: 'main',           // the pane a narrow screen shows: path, main, case
    urgentOpen: false,
    case: newCase(),
    intakeSkip: new Set(),  // entity keys the user left out of the intake
    dirty: false,          // the case changed since it was last saved to a file
    // Choices for this export only.
    exports: { format: '', defang: null, redact: true },
    edited: null,          // the record text the user edited by hand: { text, base, out }. Never in a case file
    ai: newAi(),
    draft: null            // the report template that is open in the editor
};
