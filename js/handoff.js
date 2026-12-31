// === JS: Handoff & Deep Links ===
// The contract is ECOSYSTEM.md section 2. A packet, from a window or the clipboard, is hostile until cleaned, and
// nothing in it is applied before the user chooses Use. Packets hold case data: they stay in memory, never in a URL.
const PACKET_FROM = { totalosint: 'TotalOSINT', totaltriage: 'TotalTriage', totalhunt: 'TotalHunt' };
const PACKET_LIMITS = { size: 1000000, entities: 1000, note: 10000 };
const HANDOFF = { timeout: 10000 };
const SIBLINGS = { totalhunt: { name: 'TotalHunt', setting: 'huntUrl' }, totalosint: { name: 'TotalOSINT', setting: 'osintUrl' } };
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

// A clean copy of a packet (an object, or its JSON text), or an Error that says why it is refused. Known keys only.
function cleanPacket(data) {
    const fail = msg => { throw new Error(`The handoff was refused: ${msg}.`); };
    let text, j;
    try { text = typeof data === 'string' ? data : JSON.stringify(data); } catch(e) { fail('it cannot be read'); }
    if(typeof text !== 'string') fail('it cannot be read');
    if(text.length > PACKET_LIMITS.size) fail('it is too large (limit 1 MB)');
    try { j = JSON.parse(text); } catch(e) { fail('it is not valid JSON'); }
    if(!isObject(j) || j.app !== 'total' || j.kind !== 'handoff') fail('it is not a handoff packet');
    if(j.v !== 1) fail('its version is not one this copy of TotalTriage knows');
    if(typeof j.from !== 'string' || !Object.hasOwn(PACKET_FROM, j.from)) fail('the sender is not a known app');
    const isNote = n => n === undefined || (typeof n === 'string' && n.length <= PACKET_LIMITS.note);
    if(!isNote(j.note)) fail('its note is not valid');
    if(!Array.isArray(j.entities) || j.entities.length > PACKET_LIMITS.entities) fail(`entities must be a list of at most ${PACKET_LIMITS.entities}`);

    const res = { from: j.from, note: j.note || '', entities: [], playbook: '', missing: '', skipped: 0, rejected: 0 };
    // Only an ID this copy has is used. One of the right shape is kept apart, to say which playbook to add.
    const id = isObject(j.target) ? j.target.playbook : undefined;
    if(isPlaybookId(id)) { if(app.playbooks.has(id)) res.playbook = id; else res.missing = id; }
    const seen = new Set();
    j.entities.forEach(e => {
        if(!isObject(e) || typeof e.type !== 'string') return res.rejected++;
        if(!Object.hasOwn(ENTITY_TYPES, e.type)) return res.skipped++;
        const found = cleanEntity(e.type, e.value), verdict = e.verdict === undefined || e.verdict === '' ? 'Untriaged' : e.verdict;
        // The contract wants real values, so one that is written defanged is not valid.
        if(!found || (!['process', 'file'].includes(e.type) && refang(e.value) !== e.value) || (e.sub !== undefined && e.sub !== '' && e.sub !== found.sub)
            || !VERDICTS.includes(verdict) || !isNote(e.note)) return res.rejected++;
        const key = entityKey(found);
        if(seen.has(key)) return;
        seen.add(key);
        res.entities.push({ ...found, verdict, note: e.note || '' });
    });
    return res;
}
const looksLikePacket = text => /^\s*\{/.test(text) && /"app"\s*:\s*"total"/.test(text);

// --- Receiving ---
let packet = null; // the one waiting for Use or Ignore

function receivePacket(data) {
    packet = null;
    let clean;
    try { clean = cleanPacket(data); } catch(e) { return showToast(e.message, 'error'); }
    if(!clean.entities.length && !clean.playbook && !clean.missing && !clean.note.trim()) return showToast('The handoff held nothing TotalTriage can use.', 'warning');
    packet = clean;
    renderPacket();
    openDialog('packet-modal');
}
function renderPacket() {
    byId('packet-from').textContent = `It says it is from ${PACKET_FROM[packet.from]}. That is not proof. Nothing is added until you choose Use.`;
    const problems = [];
    if(packet.missing) problems.push(`It asks for the playbook ${packet.missing}, which this copy does not have. Add it in Settings, or pick another below.`);
    if(packet.rejected) problems.push(`Values refused because they are not valid: ${packet.rejected}`);
    if(packet.skipped) problems.push(`Values skipped because TotalTriage does not know their type: ${packet.skipped}`);
    byId('packet-problems').replaceChildren(...problems.map(t => h('li', {}, t)));
    const list = packet.entities.slice(0, 200);
    byId('packet-entities').replaceChildren(...list.map(e => h('li', {}, h('span', { class: 'tag' }, e.sub || ENTITY_TYPES[e.type]), ' ', h('code', {}, displayText(e.value)),
        e.verdict !== 'Untriaged' && h('span', { class: 'text-muted' }, ` ${e.verdict}`), secretTag(e.value), e.note && h('div', { class: 'text-muted' }, displayText(e.note)))),
        ...(packet.entities.length > list.length ? [h('li', {}, `and ${packet.entities.length - list.length} more`)] : []));
    byId('packet-note').textContent = displayText(packet.note);
    const open = hasCase(), select = byId('packet-playbook');
    byId('packet-where').textContent = open ? 'They are added to the open case. Verdicts and notes you already have stay.' : 'They start a new case.';
    select.replaceChildren(h('option', { value: '' }, open ? 'Keep the open playbook' : 'Decide on the alert page'), ...[...app.playbooks.values()].map(({ item }) => h('option', { value: item.id }, item.title)));
    select.value = packet.playbook;
}
function usePacket() {
    if(!packet) return;
    const { entities, note, from } = packet, chosen = byId('packet-playbook').value, open = hasCase();
    packet = null;
    closeDialog('packet-modal');
    if(!open) startNewCase(app.playbooks.has(chosen) ? chosen : START_PLAYBOOK);
    const c = app.case, full = [];
    addParts(entities, full);
    entities.forEach(e => {
        const mine = c.entities.get(entityKey(e));
        if(!mine) return;
        if(mine.verdict === 'Untriaged') mine.verdict = e.verdict;
        if(!mine.note.trim()) mine.note = e.note;
    });
    let noteLost = false;
    if(note.trim()) {
        const text = [field('notes'), `Note that came with a handoff from ${PACKET_FROM[from]}: ${note.trim()}`].filter(Boolean).join('\n');
        if(text.length <= LIMITS.long) setField('notes', text); else noteLost = true;
    }
    app.dirty = true;
    if(open && chosen && chosen !== c.playbook) switchPlaybook(chosen);
    else setView(open ? app.view : chosen ? 'step' : 'intake');
    if(full.length || noteLost) showToast(full.length ? 'The entity list is full, so some values were left out.' : 'The note did not fit and was left out.', 'warning');
    else showToast(`Added: ${plural(entities.length, 'value')}.`, 'success');
}
function ignorePacket() {
    packet = null;
    closeDialog('packet-modal');
}

// Over http(s) both sides must be this origin. From disk the origin is "null", and messages are posted to "*".
const fromDisk = () => location.protocol === 'file:';
const originOk = origin => fromDisk() ? origin === 'null' || origin === 'file://' : origin === location.origin;
const targetOrigin = () => fromDisk() ? '*' : location.origin;

// Listens for one packet from the window that opened this one, for a short time.
function startReceiving() {
    const opener = window.opener;
    if(!opener) return;
    let timer = 0;
    const stop = () => {
        window.removeEventListener('message', receive);
        clearTimeout(timer);
        window.opener = null;
    };
    const receive = e => {
        if(e.source !== opener || !originOk(e.origin) || !isObject(e.data) || e.data.kind !== 'handoff') return;
        stop();
        receivePacket(e.data);
    };
    window.addEventListener('message', receive);
    timer = setTimeout(stop, HANDOFF.timeout);
    opener.postMessage({ app: 'total', v: 1, kind: 'ready' }, targetOrigin());
}

// --- Sending ---
// Where a sibling is, or null if the address in Settings must not be opened. It is checked every time.
function siblingUrl(name, setting, base = location.href) {
    const page = new URL(base), disk = page.protocol === 'file:';
    let url;
    try { url = new URL(setting || `../${name}/${disk ? 'index.html' : ''}`, page.href.split(/[?#]/)[0]); } catch(e) { return null; }
    url.hash = '';
    // From disk the packet is posted to "*", so never a web address, and not a network share either.
    if(disk) return url.protocol === 'file:' && !url.host ? url.href : null;
    return url.origin === page.origin ? url.href : null;
}

// The entities a tool step sends, by the types it asks for, and those of these types it leaves out. An indicator the
// user marked Clean is left out while others remain: the office address would bury the attacker's in the results. A
// mail address can be a user name, so it stands in while the case has no user.
function entitiesFor(types) {
    const all = entitiesOf().filter(e => types.includes(e.type));
    if(types.includes('user') && !types.includes('email') && !all.some(e => e.type === 'user')) all.push(...entitiesOf('email').filter(e => !['Malicious', 'Suspicious'].includes(e.verdict)));
    const skip = all.filter(e => INDICATORS.includes(e.type) && e.verdict === 'Clean' && all.some(x => x.type === e.type && x.verdict !== 'Clean'));
    return { send: all.filter(e => !skip.includes(e)), skip };
}
// Verdicts go along. Notes stay here, because the other apps do not need them.
const makePacket = (entities, recipe) => ({
    app: 'total', v: 1, kind: 'handoff', from: 'totaltriage', ...(recipe && { target: { recipe } }),
    entities: entities.slice(0, PACKET_LIMITS.entities).map(e => ({ type: e.type, ...(e.sub && { sub: e.sub }), value: e.value, ...(e.verdict !== 'Untriaged' && { verdict: e.verdict }) })), note: ''
});

const pendingSends = new Set(); // functions that stop waiting for an app that was opened
function clearHandoffNote() {
    pendingSends.forEach(stop => stop());
    byId('handoff-note').classList.add('hidden');
    byId('handoff-note').replaceChildren();
}
// The line above the page that says what happened to a handoff. With a packet it offers the clipboard.
function handoffNote(message, name, data) {
    const box = byId('handoff-note');
    box.classList.remove('hidden');
    box.replaceChildren(h('span', {}, message), ...(data ? [button('Copy instead', async () => {
        const copied = await writeClipboard(JSON.stringify(data));
        showToast(copied ? `Copied. Paste it into ${name}.` : 'Copy failed', copied ? 'success' : 'error');
    })] : []), h('button', { class: 'chip-x', 'aria-label': 'Close this message', title: 'Close', onclick: () => { box.classList.add('hidden'); byId('view-title')?.focus({ preventScroll: true }); } }, '×'));
}

// Opens a sibling, at a recipe if there is one, and hands over the entities. Only the public recipe ID is in the address.
function openSibling(id, entities, recipe = '') {
    const { name, setting } = SIBLINGS[id], base = siblingUrl(name, app.settings[setting]);
    const data = entities.length ? makePacket(entities, recipe) : null;
    if(!base) return handoffNote(`The ${name} address in Settings cannot be opened from this page. Open ${name} yourself${recipe ? `, and choose the recipe ${recipe}` : ''}.`, name, data);
    const url = base + (recipe ? `#r=${recipe}` : '');
    if(!data) return openExternal(url);
    // The one window.open without noopener: the two apps talk through it.
    const child = window.open(url, '_blank');
    if(!child) return handoffNote(`The browser did not open ${name}.`, name, data);
    handoffNote(`Waiting for ${name} to take ${plural(data.entities.length, 'value')}…`, name, data);
    let timer = 0;
    const stop = () => { window.removeEventListener('message', receive); clearTimeout(timer); pendingSends.delete(stop); };
    const receive = e => {
        if(e.source !== child || !originOk(e.origin) || e.data?.app !== 'total' || e.data.v !== 1 || e.data.kind !== 'ready') return;
        stop();
        child.postMessage(data, targetOrigin());
        handoffNote(`Sent to ${name}: ${plural(data.entities.length, 'value')}. Choose Use there.`, name);
    };
    window.addEventListener('message', receive);
    timer = setTimeout(() => { stop(); handoffNote(`${name} did not answer, so nothing was sent. It may be missing, or a version that cannot receive yet.`, name, data); }, HANDOFF.timeout);
    pendingSends.add(stop);
}
// The buttons under the entity list: everything the other app can use.
function sendEntities(id) {
    const entities = id === 'totalosint' ? entitiesOf(...INDICATORS) : entitiesOf();
    if(!entities.length) return showToast(id === 'totalosint' ? 'There are no addresses, domains, hashes, or CVEs to look up.' : 'There are no entities to send.', 'warning');
    openSibling(id, entities);
}

// --- Deep links ---
// #pb=<playbook ID>. It never replaces an open case.
function applyDeepLink() {
    const id = new URLSearchParams(location.hash.slice(1)).get('pb');
    if(id === null) return;
    if(!app.playbooks.has(id)) return showToast(isPlaybookId(id) ? `This copy has no playbook "${id}". Add it in Settings.` : 'The link does not name a playbook.', 'warning');
    if(hasCase()) return showToast('A case is open. Choose the playbook under Other playbooks.', 'warning');
    startNewCase(id);
}
