#!/usr/bin/env node
'use strict';

// 局域网设备盘点 —— 读系统 ARP/邻居表，识别厂商，可选探测常见端口。
// 只读本机已有的邻居缓存 + 对本网段做轻量连接探测，不扫公网。
// 用法:
//   node lan.js               列出设备
//   node lan.js --no-scan     只列表，不探端口
//   node lan.js --ports 22,80,443 --json

const os = require('os');
const net = require('net');
const { execSync } = require('child_process');

const C = {
  reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m',
  red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m',
  cyan: '\x1b[36m', gray: '\x1b[90m'
};
const COLOR = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const paint = (code, text) => (COLOR ? code + text + C.reset : text);

const OUI = {
  '00:1b:63': 'Apple', '3c:22:fb': 'Apple', 'a4:83:e7': 'Apple', 'f0:18:98': 'Apple',
  '8c:85:90': 'Apple', '00:03:93': 'Apple', 'dc:2b:2a': 'Apple',
  '00:12:fb': 'Samsung', '34:23:ba': 'Samsung', '5c:0a:5b': 'Samsung', '8c:77:12': 'Samsung',
  '64:09:80': 'Xiaomi', '78:11:dc': 'Xiaomi', '50:8f:4c': 'Xiaomi', '28:6c:07': 'Xiaomi',
  '00:e0:fc': 'Huawei', '48:46:fb': 'Huawei', '70:72:3c': 'Huawei', '04:bd:70': 'Huawei',
  '50:c7:bf': 'TP-Link', 'ec:08:6b': 'TP-Link', '14:cc:20': 'TP-Link', '98:da:c4': 'TP-Link',
  '00:1b:21': 'Intel', '3c:97:0e': 'Intel', '8c:16:45': 'Intel', 'a4:bb:6d': 'Intel',
  'b8:27:eb': 'Raspberry Pi', 'dc:a6:32': 'Raspberry Pi', 'e4:5f:01': 'Raspberry Pi', '2c:cf:67': 'Raspberry Pi',
  '00:14:22': 'Dell', 'b8:2a:72': 'Dell', '00:1f:29': 'HP', '3c:d9:2b': 'HP', '9c:b6:54': 'HP',
  '68:f7:28': 'Lenovo', '00:59:07': 'Lenovo',
  '00:0c:29': 'VMware', '00:50:56': 'VMware', '00:05:69': 'VMware',
  '3c:5a:b4': 'Google', 'f4:f5:d8': 'Google',
  '5c:aa:fd': 'Sonos', '78:28:ca': 'Sonos',
  '24:0a:c4': 'Espressif (IoT)', '84:0d:8e': 'Espressif (IoT)', '5c:cf:7f': 'Espressif (IoT)',
  'b0:be:76': 'TP-Link', 'c4:41:1e': 'Belkin', '00:1d:ba': 'Sony',
  'f8:ff:c2': 'Apple', '70:3e:ac': 'Apple', 'b8:78:26': 'Nintendo', '98:b6:e9': 'Nintendo'
};

const DEFAULT_PORTS = [22, 53, 80, 443, 445, 3389, 5000, 8080, 8443, 9100, 62078];
const PORT_NAMES = {
  22: 'ssh', 53: 'dns', 80: 'http', 443: 'https', 445: 'smb', 3389: 'rdp',
  5000: 'upnp?', 8080: 'http-alt', 8443: 'https-alt', 9100: 'printer', 62078: 'iphone-sync'
};

function normMac(raw) {
  const hex = raw.replace(/[^0-9a-f]/gi, '').toLowerCase();
  if (hex.length < 12) return null;
  const parts = hex.slice(0, 12).match(/.{2}/g);
  return parts.join(':');
}

function vendorOf(mac) {
  if (!mac) return { vendor: '未知', randomized: false };
  const first = parseInt(mac.slice(0, 2), 16);
  const randomized = (first & 0x02) !== 0;
  const vendor = OUI[mac.slice(0, 8)] || (randomized ? '随机 MAC（隐私地址）' : '未收录厂商');
  return { vendor, randomized };
}

function parseNeighbors() {
  const found = new Map();
  const add = (ip, mac) => {
    if (!net.isIPv4(ip)) return;
    const clean = normMac(mac);
    if (!clean || clean === 'ff:ff:ff:ff:ff:ff' || clean === '00:00:00:00:00:00') return;
    const first = Number(ip.split('.')[0]);
    if (first >= 224) return;
    found.set(ip, clean);
  };

  try {
    if (process.platform === 'win32') {
      const out = execSync('arp -a', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      for (const line of out.split(/\r?\n/)) {
        const m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F-]{17}|[0-9a-fA-F]{12})/);
        if (m) add(m[1], m[2]);
      }
    } else if (process.platform === 'linux') {
      const out = execSync('ip neigh', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      for (const line of out.split(/\r?\n/)) {
        const m = line.match(/(\d{1,3}(?:\.\d{1,3}){3}).*lladdr\s+([0-9a-fA-F:]{17})/);
        if (m) add(m[1], m[2]);
      }
    } else {
      const out = execSync('arp -an', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      for (const line of out.split(/\r?\n/)) {
        const m = line.match(/\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F:]+)/);
        if (m) add(m[1], m[2]);
      }
    }
  } catch {
    // 命令不可用时返回空表
  }
  return found;
}

function localAddresses() {
  const out = [];
  for (const [name, list] of Object.entries(os.networkInterfaces())) {
    for (const info of list || []) {
      if (info.family === 'IPv4' && !info.internal) out.push({ iface: name, address: info.address, mask: info.netmask });
    }
  }
  return out;
}

function probePort(ip, port, timeout) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let done = false;
    const finish = (ok) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(timeout);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    socket.connect(port, ip);
  });
}

async function scanHost(ip, ports, timeout, concurrency) {
  const open = [];
  const queue = [...ports];
  const workers = Array.from({ length: Math.min(concurrency, ports.length) }, async () => {
    while (queue.length) {
      const port = queue.shift();
      if (await probePort(ip, port, timeout)) open.push(port);
    }
  });
  await Promise.all(workers);
  return open.sort((a, b) => a - b);
}

const HELP = `
局域网设备盘点 —— 读系统 ARP/邻居表，识别厂商，可选探测常见端口

用法
  node lan.js [选项]

选项
  --no-scan            只读邻居表，不探测端口（最快）
  --ports 22,80,443    自定义要探测的端口，逗号分隔
  --timeout 400        单端口连接超时毫秒数（默认 400）
  --json               以 JSON 输出
  -h, --help           显示本说明

示例
  node lan.js
  node lan.js --no-scan
  node lan.js --ports 80,443 --timeout 300

说明
  只读本机已有的邻居缓存，不扫网段、不碰公网。看不到从未与本机通信过的设备。
`;

async function main() {
  const argv = process.argv.slice(2);
  const json = argv.includes('--json');
  const noScan = argv.includes('--no-scan');
  const portsIdx = argv.indexOf('--ports');
  const timeoutIdx = argv.indexOf('--timeout');
  const ports = portsIdx >= 0 ? argv[portsIdx + 1].split(',').map(Number).filter(Boolean) : DEFAULT_PORTS;
  const timeout = timeoutIdx >= 0 ? Number(argv[timeoutIdx + 1]) : 400;

  if (argv.includes('-h') || argv.includes('--help')) {
    console.log(HELP);
    return;
  }

  const neighbors = parseNeighbors();
  const locals = localAddresses();
  const devices = [...neighbors.entries()].map(([ip, mac]) => {
    const { vendor, randomized } = vendorOf(mac);
    return { ip, mac, vendor, randomized, openPorts: [] };
  }).sort((a, b) => {
    const na = a.ip.split('.').map(Number);
    const nb = b.ip.split('.').map(Number);
    return na[3] - nb[3] || na[2] - nb[2];
  });

  if (!json) {
    console.log('');
    console.log(paint(C.bold, '局域网设备盘点'));
    console.log(paint(C.gray, '─'.repeat(64)));
    console.log('本机地址');
    for (const l of locals) console.log(paint(C.gray, `  ${l.address.padEnd(16)} ${l.mask.padEnd(16)} ${l.iface}`));
    console.log('');
    console.log(`邻居表中 ${devices.length} 台设备${noScan ? '' : `，正在探测 ${ports.length} 个端口…`}`);
  }

  if (!noScan) {
    for (const d of devices) {
      d.openPorts = await scanHost(d.ip, ports, timeout, 8);
      if (!json && process.stderr.isTTY) process.stderr.write(paint(C.gray, `  探测 ${d.ip}            \r`));
    }
    if (!json && process.stderr.isTTY) process.stderr.write(' '.repeat(40) + '\r');
  }

  if (json) {
    console.log(JSON.stringify({ host: os.hostname(), interfaces: locals, devices }, null, 2));
  } else {
    console.log('');
    const ipW = Math.max(15, ...devices.map((d) => d.ip.length));
    console.log(paint(C.bold, `${'IP'.padEnd(ipW)}  ${'MAC'.padEnd(17)}  ${'厂商'.padEnd(18)} 开放端口`));
    console.log(paint(C.gray, '─'.repeat(64)));
    for (const d of devices) {
      const portsText = d.openPorts.length
        ? d.openPorts.map((p) => (PORT_NAMES[p] ? `${p}/${PORT_NAMES[p]}` : String(p))).join(' ')
        : paint(C.gray, noScan ? '-' : '无');
      const vendor = d.randomized ? paint(C.yellow, d.vendor) : d.vendor;
      console.log(`${d.ip.padEnd(ipW)}  ${d.mac.padEnd(17)}  ${vendor.padEnd(18)} ${portsText}`);
    }
    console.log('');
    if (devices.some((d) => d.openPorts.includes(23))) console.log(paint(C.red, '有设备开放 23/telnet，明文协议，能关就关。'));
    if (devices.some((d) => d.openPorts.includes(445))) console.log(paint(C.yellow, '有设备开放 445/smb，注意勒索软件横向移动的常见入口。'));
    console.log(paint(C.dim, '说明：只在邻居缓存基础上做本网段探测，不扫描公网地址。'));
    console.log('');
  }
}

main();
