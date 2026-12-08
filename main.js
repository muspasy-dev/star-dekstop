const { app, BrowserWindow, Menu, shell, ipcMain, safeStorage } = require('electron');
const path = require('path');
const fs = require('fs');
const { spawn, execFile } = require('child_process');
const { loadNodes } = require('./lib/parse');
const { buildConfig } = require('./lib/config');
const sysproxy = require('./lib/sysproxy');

const PORT = 10808;
let win = null, child = null;
let status = { state: 'off', msg: 'Отключено' };
let store = { key: '', nodes: [], selected: 0 };
let gen = 0; // номер попытки подключения (защита от гонок)

if (!app.requestSingleInstanceLock()) app.quit();

/* ---------- хранилище ключа (шифруется средствами ОС) ---------- */
const storeFile = () => path.join(app.getPath('userData'), 'vault.dat');
function saveStore() {
  const json = JSON.stringify(store);
  const enc = safeStorage.isEncryptionAvailable();
  const data = enc ? safeStorage.encryptString(json) : Buffer.from(json);
  fs.writeFileSync(storeFile(), Buffer.concat([Buffer.from(enc ? 'E' : 'P'), data]));
}
function loadStore() {
  try {
    const b = fs.readFileSync(storeFile());
    const body = b.subarray(1);
    store = JSON.parse(b[0] === 69 ? safeStorage.decryptString(body) : body.toString());
  } catch (e) {}
}
function removeStore() { try { fs.unlinkSync(storeFile()); } catch (e) {} store = { key: '', nodes: [], selected: 0 }; }

/* ---------- состояние для интерфейса ---------- */
const publicState = () => ({
  hasKey: !!store.key,
  masked: store.key ? '••••' + store.key.slice(-4) : '',
  nodes: store.nodes.map(n => n.name),
  selected: store.selected,
  status
});
function setStatus(state, msg) {
  status = { state, msg };
  if (win && !win.isDestroyed()) win.webContents.send('vpn:status', status);
}

/* ---------- ядро sing-box ---------- */
const coreName = process.platform === 'win32' ? 'sing-box.exe' : 'sing-box';
const corePath = () => path.join(app.isPackaged ? process.resourcesPath : __dirname, 'bin', coreName);
const run = (f, a) => new Promise((res, rej) =>
  execFile(f, a, { windowsHide: true }, (e, o, se) => e ? rej(new Error((se || o || e.message).toString().trim())) : res(o)));
const lastLines = s => s.split(/\r?\n/).filter(Boolean).slice(-4).join(' | ').slice(0, 300);

async function disconnect(silent) {
  gen++;
  const c = child; child = null;
  if (c) {
    await new Promise(r => { c.once('exit', r); try { c.kill(); } catch (e) { r(); } setTimeout(r, 2500); });
  }
  await sysproxy.disable().catch(() => {});
  if (!silent) setStatus('off', 'Отключено');
}

async function connect(mode, idx) {
  if (!store.nodes.length) { setStatus('error', 'Сначала добавьте ключ в настройках'); return { ok: false }; }
  if (mode === 'tun' && process.platform !== 'win32') {
    setStatus('error', 'TUN пока только в Windows. Используйте Proxy'); return { ok: false };
  }
  await disconnect(true);
  const my = gen;
  if (Number.isInteger(idx) && store.nodes[idx]) store.selected = idx;
  const bin = corePath();
  if (!fs.existsSync(bin)) { setStatus('error', 'Не найдено ядро sing-box'); return { ok: false }; }

  setStatus('connecting', 'Подключение…');
  const cfgFile = path.join(app.getPath('userData'), 'config.json');
  fs.writeFileSync(cfgFile, JSON.stringify(buildConfig(store.nodes[store.selected], mode, PORT), null, 2));
  try { await run(bin, ['check', '-c', cfgFile]); }
  catch (e) { setStatus('error', 'Ошибка конфигурации: ' + lastLines(e.message)); return { ok: false }; }
  if (my !== gen) return { ok: false };

  const c = spawn(bin, ['run', '-c', cfgFile], { windowsHide: true, cwd: path.dirname(bin) });
  child = c;
  let log = '';
  const result = await new Promise(res => {
    const on = d => { log += d.toString(); if (/sing-box started/.test(log)) res(true); };
    c.stdout.on('data', on); c.stderr.on('data', on);
    c.once('exit', () => res(false)); c.once('error', e => { log += e.message; res(false); });
    setTimeout(() => res(false), 12000);
  });
  if (my !== gen) return { ok: false };
  if (!result) {
    const msg = lastLines(log) || 'ядро не запустилось';
    await disconnect(true);
    setStatus('error', 'Не удалось подключиться: ' + msg);
    return { ok: false };
  }
  if (mode === 'proxy') {
    try { await sysproxy.enable(PORT); }
    catch (e) { await disconnect(true); setStatus('error', 'Не удалось включить системный прокси: ' + e.message); return { ok: false }; }
  }
  c.once('exit', () => {
    if (child === c) { child = null; sysproxy.disable().catch(() => {}); setStatus('error', 'Соединение прервано'); }
  });
  saveStore();
  setStatus('on', 'Подключено');
  return { ok: true };
}

/* ---------- IPC ---------- */
ipcMain.handle('vpn:state', () => publicState());
ipcMain.handle('vpn:setKey', async (_, text) => {
  try {
    const { nodes, skipped } = await loadNodes(String(text || ''));
    if (!nodes.length) {
      const why = skipped.length ? ' (' + skipped[0] + ')' : '';
      throw new Error('Не удалось распознать ключ' + why + '. Нужна ссылка vless/vmess/trojan/ss/hysteria2 или адрес подписки');
    }
    await disconnect(false);
    store = { key: String(text).trim(), nodes, selected: 0 };
    saveStore();
    return { ok: true, state: publicState(), note: skipped.length ? 'Пропущено серверов: ' + skipped.length : '' };
  } catch (e) { return { ok: false, error: e.message }; }
});
ipcMain.handle('vpn:clearKey', async () => { await disconnect(false); removeStore(); return { ok: true, state: publicState() }; });
ipcMain.handle('vpn:select', (_, i) => { if (store.nodes[i]) { store.selected = i; if (store.key) saveStore(); } return true; });
ipcMain.handle('vpn:connect', (_, mode, i) => connect(mode, i));
ipcMain.handle('vpn:disconnect', () => disconnect(false));

/* ---------- окно ---------- */
function createWindow() {
  win = new BrowserWindow({
    width: 1000, height: 680, minWidth: 360, minHeight: 520,
    backgroundColor: '#050506', title: 'Star VPN',
    icon: path.join(__dirname, 'app/icons/icon-512.png'),
    autoHideMenuBar: true, show: false,
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, sandbox: true, nodeIntegration: false }
  });
  Menu.setApplicationMenu(null);
  win.loadFile(path.join(__dirname, 'app/index.html'));
  win.once('ready-to-show', () => win.show());
  win.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; });
  win.webContents.on('will-navigate', e => e.preventDefault());
}

app.whenReady().then(async () => {
  loadStore();
  await sysproxy.cleanupStale(PORT);
  createWindow();
  app.on('activate', () => { if (!BrowserWindow.getAllWindows().length) createWindow(); });
});
app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
app.on('before-quit', () => { const c = child; child = null; if (c) { try { c.kill(); } catch (e) {} } sysproxy.disableSync(); });
app.on('window-all-closed', () => { app.quit(); });
