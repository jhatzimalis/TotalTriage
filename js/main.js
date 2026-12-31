// === JS: Initialization ===
function init() {
    loadState();
    applySuite();
    setupListeners();
    renderAll();
    applyDeepLink();
    startReceiving();
}

function setupListeners() {
    byId('view-tabs').addEventListener('click', e => { const b = e.target.closest('button'); if(b) setView(b.dataset.view, false); });
    byId('pane-tabs').addEventListener('click', e => { const b = e.target.closest('button'); if(b) setTab(b.dataset.tab); });
    byId('case-notes').addEventListener('input', e => { setField('notes', e.target.value); renderCaseBar(); refreshRecord(); });
    byId('case-notes').maxLength = LIMITS.long;
    byId('timeline-text').addEventListener('keydown', e => { if(e.key === 'Enter' && !e.isComposing && !e.ctrlKey && !e.metaKey) { e.preventDefault(); submitTimeline(); } });
    byId('own-text').addEventListener('keydown', e => { if(e.key === 'Enter' && !e.isComposing && !e.ctrlKey && !e.metaKey) { e.preventDefault(); submitOwnAction(); } });
    // The preview follows the escalation fields.
    byId('view').addEventListener('input', () => { refreshRecord(); scheduleIntake(); });
    document.querySelector('main').addEventListener('input', e => { if(e.target.matches(SECRET_FIELDS)) flagSecret(e.target, true); });
    document.addEventListener('keydown', handleGlobalKey);
    window.addEventListener('hashchange', applyDeepLink);
    window.addEventListener('beforeprint', preparePrint);
    window.addEventListener('afterprint', endPrint);
    byId('timeline-clock').textContent = clockHint();
    // The case is only in memory.
    window.addEventListener('beforeunload', e => { if(hasUnsaved() || draftChanged()) { e.preventDefault(); e.returnValue = ''; } });
    // A shared setting changed in another tab or app.
    window.addEventListener('storage', e => {
        if(e.key !== SUITE_KEY && e.key !== null) return;
        app.suite = readSuite();
        app.exports.defang = null;
        applySuite();
    });
    let down = null;
    document.querySelectorAll('.modal-overlay').forEach(m => {
        m.addEventListener('mousedown', e => { down = e.target; });
        m.addEventListener('mouseup', e => { if(e.target === m && down === m) closeDialog(m.id); down = null; });
    });
}
window.app = app;
document.addEventListener('DOMContentLoaded', init);
