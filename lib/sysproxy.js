'use strict';
// Системный прокси: Windows (реестр + уведомление WinINet) и macOS (networksetup).
const { execFile, execFileSync } = require('child_process');
const KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
const REFRESH =
  "$s='[DllImport(\"wininet.dll\")] public static extern bool InternetSetOption(IntPtr h,int o,IntPtr b,int l);';" +
  "$t=Add-Type -MemberDefinition $s -Name W -Namespace N -PassThru;" +
  "$t::InternetSetOption([IntPtr]::Zero,39,[IntPtr]::Zero,0)|Out-Null;" +
  "$t::InternetSetOption([IntPtr]::Zero,37,[IntPtr]::Zero,0)|Out-Null";
const run = (f, a) => new Promise((res, rej) =>
  execFile(f, a, { windowsHide: true }, (e, o, se) => e ? rej(new Error((se || e.message).trim())) : res(o)));
const win = process.platform === 'win32';
let enabled = false;

async function macServices() {
  const out = await run('networksetup', ['-listallnetworkservices']);
  return out.split('\n').slice(1).map(s => s.trim()).filter(s => s && !s.startsWith('*'));
}

async function enable(port) {
  if (win) {
    const add = (n, t, d) => run('reg.exe', ['add', KEY, '/v', n, '/t', t, '/d', d, '/f']);
    await add('ProxyServer', 'REG_SZ', '127.0.0.1:' + port);
    await add('ProxyOverride', 'REG_SZ', 'localhost;127.*;10.*;172.16.*;192.168.*;<local>');
    await add('ProxyEnable', 'REG_DWORD', '1');
    await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', REFRESH]).catch(() => {});
  } else if (process.platform === 'darwin') {
    for (const s of await macServices()) {
      for (const f of ['-setwebproxy', '-setsecurewebproxy', '-setsocksfirewallproxy'])
        await run('networksetup', [f, s, '127.0.0.1', String(port)]);
    }
  }
  enabled = true;
}

async function disable() {
  if (!enabled) return;
  enabled = false;
  if (win) {
    await run('reg.exe', ['add', KEY, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '0', '/f']);
    await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', REFRESH]).catch(() => {});
  } else if (process.platform === 'darwin') {
    for (const s of await macServices())
      for (const f of ['-setwebproxystate', '-setsecurewebproxystate', '-setsocksfirewallproxystate'])
        await run('networksetup', [f, s, 'off']).catch(() => {});
  }
}

function disableSync() {
  if (!enabled) return;
  enabled = false;
  try {
    if (win) {
      execFileSync('reg.exe', ['add', KEY, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '0', '/f'], { windowsHide: true });
      try { execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', REFRESH], { windowsHide: true, timeout: 5000 }); } catch (e) {}
    } else if (process.platform === 'darwin') {
      const out = execFileSync('networksetup', ['-listallnetworkservices']).toString();
      for (const s of out.split('\n').slice(1).map(x => x.trim()).filter(x => x && !x.startsWith('*')))
        for (const f of ['-setwebproxystate', '-setsecurewebproxystate', '-setsocksfirewallproxystate'])
          try { execFileSync('networksetup', [f, s, 'off']); } catch (e) {}
    }
  } catch (e) {}
}

// Если прошлый запуск завершился аварийно и оставил наш прокси включённым — выключаем.
async function cleanupStale(port) {
  if (!win) return;
  try {
    const o = await run('reg.exe', ['query', KEY, '/v', 'ProxyServer']);
    if (o.includes('127.0.0.1:' + port)) { enabled = true; await disable(); }
  } catch (e) {}
}

module.exports = { enable, disable, disableSync, cleanupStale };
