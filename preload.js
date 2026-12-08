const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('vpn', {
  state: () => ipcRenderer.invoke('vpn:state'),
  setKey: t => ipcRenderer.invoke('vpn:setKey', t),
  clearKey: () => ipcRenderer.invoke('vpn:clearKey'),
  select: i => ipcRenderer.invoke('vpn:select', i),
  connect: (mode, i) => ipcRenderer.invoke('vpn:connect', mode, i),
  disconnect: () => ipcRenderer.invoke('vpn:disconnect'),
  onStatus: cb => ipcRenderer.on('vpn:status', (_, s) => cb(s))
});
