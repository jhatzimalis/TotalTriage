// === JS: Tour ===
// The guide on the example case: a line above the page, with Next and Back. It only opens pages and changes nothing.
const TOUR = [
    { view: 'intake', text: 'This is the alert as it came in. Paste yours the same way: addresses and domains are found for you, and a playbook is suggested.' },
    { step: 'mfa', text: 'The playbook asks one question at a time. The answer picks the next one, and the field below it says what was seen and where. New here? Read "How to check" and "Watch out".' },
    { step: 'others', text: 'Nothing was found here. That counts only if the search could have found it, so the box under the answer has to be ticked.' },
    { step: 'tokens', text: 'This log was missing, so the answer is "Can\'t tell". It is written down as a gap, and the case went on. You never have to guess.' },
    { view: 'step', step: 'stakes', urgent: true, text: 'Urgent opens by itself when an answer calls for it, or with its button at the top. It says what to save, what to contain, and in which order.' },
    { view: 'conclude', text: 'The conclusion shows the checks it rests on and which are open. It also asks what you would see if you were wrong.' },
    { view: 'record', text: 'The record was written along the way. Choose a template, turn on Escalate if someone else must act, and copy it into your ticket. To start your own case, choose New.' }
];
let tourAt = -1;

function startTour() {
    whenSafe('Open the example and close this case?', () => {
        openExample();
        if(app.case.playbook) showTour(0);
    });
}
function showTour(index) {
    const stop = TOUR[index], box = byId('tour');
    tourAt = index;
    app.urgentOpen = !!stop.urgent;
    if(stop.step) app.case.step = stop.step;
    setView(stop.view || 'step', false);
    const last = index === TOUR.length - 1;
    box.classList.remove('hidden');
    box.replaceChildren(h('span', {}, h('b', {}, `Tour ${index + 1} of ${TOUR.length}. `), stop.text),
        ...(last ? [] : [button('Next', () => showTour(index + 1), { 'data-key': 'tour-next' })]),
        ...(index ? [button('Back', () => showTour(index - 1), { 'data-key': 'tour-back' })] : []),
        button(last ? 'Done' : 'End the tour', () => { endTour(); byId('view-title')?.focus({ preventScroll: true }); }, { 'data-key': 'tour-end' }));
    focusKey(box, last ? 'tour-end' : 'tour-next');
    announce(`Tour ${index + 1} of ${TOUR.length}. ${stop.text}`);
}
function endTour() {
    if(tourAt < 0) return;
    tourAt = -1;
    byId('tour').classList.add('hidden');
    byId('tour').replaceChildren();
}
