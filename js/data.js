// === JS: Data Files ===
// Each file in data/ is one call, totaltriageData('name', {...}), around JSON in the format of a backup.
// They are classic scripts because fetch() cannot read local files when index.html is opened from disk.
const dataFiles = {};
function totaltriageData(name, data) { dataFiles[name] = data; }
