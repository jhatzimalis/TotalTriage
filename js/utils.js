// === JS: Utils ===
// === SHARED: escapeHTML, ipToInt (TotalOSINT b804b65) ===
function escapeHTML(str) {
    if (typeof str !== 'string') return '';
    return str.replace(/[&<>'"]/g, tag => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;'
    }[tag]));
}

function ipToInt(ip) {
    const parts = ip.split('.');
    if (parts.length !== 4) return 0;
    return parts.reduce((acc, octet) => (acc << 8) + parseInt(octet, 10), 0) >>> 0;
}
// === END SHARED ===

// === SHARED: defang (TotalOSINT b804b65) ===
function defang(s) {
    return s.replace(/\./g, '[.]').replace(/:/g, '[:]').replace(/@/g, '[@]').replace(/\[:\]\/\//g, '[://]')
        .replace(/(h)(tt)(?=p)/gi, (x, h, tt) => h + (tt === 'TT' ? 'XX' : 'xx'));
}
// === END SHARED ===
