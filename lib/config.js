'use strict';
// Конфиг ядра sing-box (формат 1.10). mode: 'proxy' (локальный прокси) или 'tun' (весь трафик).
function buildConfig(node, mode, port) {
  const out = JSON.parse(JSON.stringify(node.outbound));
  out.tag = 'proxy';
  const inbounds = mode === 'tun'
    ? [{ type: 'tun', tag: 'tun-in', address: ['172.19.0.1/30'], auto_route: true, strict_route: true, stack: 'mixed', sniff: true }]
    : [{ type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: port, sniff: true }];
  return {
    log: { level: 'info', timestamp: false, disable_color: true },
    dns: {
      servers: [
        { tag: 'remote', address: 'tls://1.1.1.1', detour: 'proxy' },
        { tag: 'direct', address: 'local' }
      ],
      rules: [{ outbound: 'any', server: 'direct' }],
      final: 'remote',
      strategy: 'ipv4_only'
    },
    inbounds,
    outbounds: [out, { type: 'direct', tag: 'direct' }, { type: 'dns', tag: 'dns-out' }],
    route: {
      auto_detect_interface: true,
      rules: [{ protocol: 'dns', outbound: 'dns-out' }, { ip_is_private: true, outbound: 'direct' }],
      final: 'proxy'
    }
  };
}
module.exports = { buildConfig };
