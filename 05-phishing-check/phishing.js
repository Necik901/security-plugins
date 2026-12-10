#!/usr/bin/env node
'use strict';

// 钓鱼 / 仿冒域名检测 —— 同形字、品牌相似度、可疑顶级域、域名年龄综合打分。
// 用法:
//   node phishing.js github.com github-login.xyz
//   echo "a.cn b.top" | node phishing.js
//   node phishing.js <域名> --json --no-rdap

const { domainToUnicode } = require('url');

const C = {
  reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m',
  red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m',
  cyan: '\x1b[36m', gray: '\x1b[90m'
};
const COLOR = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const paint = (code, text) => (COLOR ? code + text + C.reset : text);

const MULTI_SUFFIX = new Set([
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn',
  'co.uk', 'org.uk', 'ac.uk', 'co.jp', 'ne.jp', 'or.jp',
  'com.hk', 'com.tw', 'com.mo', 'co.kr', 'co.in', 'com.sg',
  'com.au', 'com.br', 'com.mx', 'com.tr', 'com.ru', 'co.za'
]);

const SUSPICIOUS_TLD = new Set([
  'top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'buzz', 'click', 'work',
  'link', 'live', 'rest', 'cam', 'surf', 'cyou', 'icu', 'monster', 'quest',
  'zip', 'mov', 'review', 'country', 'stream', 'download', 'loan', 'win'
]);

const SHORTENERS = new Set([
  'bit.ly', 't.co', 'tinyurl.com', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'dlvr.it', 'shorturl.at', 't.cn', 'url.cn', 'suo.im'
]);

const BRANDS = [
  { name: 'github', domains: ['github.com', 'github.io', 'githubapp.com'] },
  { name: 'google', domains: ['google.com', 'gmail.com', 'googleapis.com'] },
  { name: 'microsoft', domains: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'azure.com'] },
  { name: 'apple', domains: ['apple.com', 'icloud.com'] },
  { name: 'paypal', domains: ['paypal.com'] },
  { name: 'amazon', domains: ['amazon.com', 'aws.amazon.com'] },
  { name: 'taobao', domains: ['taobao.com', 'tmall.com'] },
  { name: 'alipay', domains: ['alipay.com'] },
  { name: 'wechat', domains: ['weixin.qq.com', 'wechat.com'] },
  { name: 'tencent', domains: ['qq.com', 'tencent.com'] },
  { name: 'icbc', domains: ['icbc.com.cn'] },
  { name: 'cmbchina', domains: ['cmbchina.com'] },
  { name: 'boc', domains: ['boc.cn', 'bankofchina.com'] },
  { name: 'binance', domains: ['binance.com'] },
  { name: 'steam', domains: ['steampowered.com', 'steamcommunity.com'] },
  { name: 'netflix', domains: ['netflix.com'] },
  { name: 'linkedin', domains: ['linkedin.com'] },
  { name: 'facebook', domains: ['facebook.com', 'fb.com', 'meta.com'] }
];

const CONFUSABLE_MAP = { rn: 'm', vv: 'w', '0': 'o', '1': 'l', '3': 'e', '5': 's', '8': 'b', '9': 'g', '$': 's', '@': 'a' };

function normalizeInput(raw) {
  let s = raw.trim();
  if (!s) return null;
  s = s.replace(/^[a-z]+:\/\//i, '');
  s = s.replace(/[?#].*$/, '');
  s = s.replace(/\/.*$/, '');
  s = s.replace(/^[^@]*@/, '');
  s = s.replace(/:\d+$/, '');
  return s.toLowerCase() || null;
}

function registrable(host) {
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_SUFFIX.has(lastTwo)) return parts.slice(-3).join('.');
  return lastTwo;
}

function levenshtein(a, b) {
  if (a === b) return 0;
  const m = a.length;
  const n = b.length;
  if (!m || !n) return m || n;
  let prev = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i += 1) {
    const cur = [i];
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
    }
    prev = cur;
  }
  return prev[n];
}

function similarity(a, b) {
  return 1 - levenshtein(a, b) / Math.max(a.length, b.length);
}

function hasMixedScript(label) {
  const scripts = [/[\u0400-\u04FF]/, /[\u0370-\u03FF]/, /[\u0530-\u058F]/, /[a-z]/];
  const hits = scripts.filter((re) => re.test(label)).length;
  return hits >= 2;
}

function deConfuse(label) {
  let s = label.replace(/rn/g, 'm').replace(/vv/g, 'w');
  for (const [from, to] of Object.entries(CONFUSABLE_MAP)) {
    s = s.split(from).join(to);
  }
  return s;
}

async function rdapAge(domain) {
  try {
    const res = await fetch('https://rdap.org/domain/' + domain, {
      headers: { accept: 'application/rdap+json, application/json' },
      signal: AbortSignal.timeout(6000)
    });
    if (!res.ok) return null;
    const data = await res.json();
    const reg = (data.events || []).find((e) => e.eventAction === 'registration' || e.eventAction === 'registered');
    if (!reg || !reg.eventDate) return null;
    return Math.floor((Date.now() - new Date(reg.eventDate).getTime()) / 86400000);
  } catch {
    return null;
  }
}

async function analyze(raw, options) {
  const host = normalizeInput(raw);
  if (!host) return null;
  const signals = [];
  const add = (name, points, detail) => signals.push({ name, points, detail });

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add('直接使用 IP 地址', 30, '银行、平台几乎不会用裸 IP 提供登录页');

  let unicodeHost = host;
  let isPunycode = false;
  if (host.includes('xn--')) {
    isPunycode = true;
    try {
      unicodeHost = domainToUnicode(host);
    } catch {
      unicodeHost = host;
    }
    add('Punycode 编码域名', 20, `真实显示为 ${unicodeHost}`);
  }
  if (/[^\x00-\x7F]/.test(host) || /[^\x00-\x7F]/.test(unicodeHost) && isPunycode) {
    if (!isPunycode) add('包含非 ASCII 字符', 20, '同形字攻击的典型特征');
  }
  const label = registrable(unicodeHost).split('.')[0];
  const asciiLabel = registrable(host).split('.')[0];
  if (hasMixedScript(label)) add('混用多种字母体系', 25, '西里尔/希腊字母混入，肉眼几乎无法分辨');

  const deConfused = deConfuse(asciiLabel);
  let brandHit = false;
  for (const brand of BRANDS) {
    if (brandHit) break;
    if (brand.domains.includes(registrable(host))) continue;
    for (const bd of brand.domains) {
      const brandLabel = bd.split('.')[0];
      if (brandLabel.length < 4) continue;
      if (asciiLabel === brandLabel) {
        add('品牌名出现在非官方域名', 30, `${bd} 才是官方的，这里是 ${host}`);
        brandHit = true;
        break;
      }
      if (similarity(asciiLabel, brandLabel) >= 0.8) {
        add('与知名品牌高度相似', 35, `${asciiLabel} ≈ ${brandLabel}（官方为 ${bd}）`);
        brandHit = true;
        break;
      }
      if (deConfused !== asciiLabel && deConfused.includes(brandLabel)) {
        add('形近字替换后命中品牌', 35, `${asciiLabel} 抹掉形近字后含 ${brandLabel}`);
        brandHit = true;
        break;
      }
      if (asciiLabel.includes(brandLabel)) {
        add('域名里夹带品牌名', 30, `${asciiLabel} 含 ${brandLabel}，常见于 github-login 这类钓鱼域`);
        brandHit = true;
        break;
      }
    }
  }

  const tld = host.split('.').pop();
  if (SUSPICIOUS_TLD.has(tld)) add('高滥用顶级域', 12, `.${tld} 注册便宜、常被批量用于钓鱼`);

  const hyphenCount = (asciiLabel.match(/-/g) || []).length;
  const digitCount = (asciiLabel.match(/\d/g) || []).length;
  if (hyphenCount >= 2) add('短横线过多', 8, `${hyphenCount} 个连字符`);
  if (digitCount >= 3) add('数字占比过高', 8, `${digitCount} 个数字`);
  if (asciiLabel.length > 20) add('主域名过长', 5, `${asciiLabel.length} 个字符`);
  if (host.split('.').length >= 5) add('子域层级过深', 8, `${host.split('.').length} 段`);

  const rd = registrable(host);
  if (SHORTENERS.has(rd)) add('短链接服务', 12, '看不到真实落地地址，需先展开再判断');

  if (options.rdap) {
    const age = await rdapAge(rd);
    if (age !== null) {
      if (age < 90) add('域名极新', 20, `注册仅 ${age} 天`);
      else if (age < 365) add('域名较新', 10, `注册 ${age} 天`);
      else signals.push({ name: '域名年龄', points: 0, detail: `已注册 ${age} 天`, neutral: true });
    }
  }

  const score = Math.min(100, signals.reduce((sum, s) => sum + (s.neutral ? 0 : s.points), 0));
  const verdict = score >= 60 ? '高危' : score >= 30 ? '可疑' : '低风险';
  return { input: raw.trim(), host, unicodeHost: unicodeHost !== host ? unicodeHost : null, score, verdict, signals };
}

async function readStdin() {
  if (process.stdin.isTTY) return '';
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

const HELP = `
钓鱼 / 仿冒域名检测 —— 同形字、品牌相似度、可疑顶级域、域名年龄综合打分

用法
  node phishing.js <域名或URL> [更多域名...] [选项]
  echo "a.top b.com" | node phishing.js

选项
  --json      以 JSON 输出
  --no-rdap   不查域名注册年龄（纯离线可用）
  -h, --help  显示本说明

示例
  node phishing.js github-login.xyz
  node phishing.js https://g00gle.com/login
  node phishing.js g00gle.com paypal-secure.top --no-rdap

退出码
  0 全部低风险   1 存在高危（≥60 分）   2 参数错误
`;

async function main() {
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const noRdap = args.includes('--no-rdap');
  if (args.includes('-h') || args.includes('--help')) {
    console.log(HELP);
    return;
  }

  let targets = args.filter((a) => !a.startsWith('--'));

  if (targets.length === 0) {
    const stdin = await readStdin();
    targets = stdin.split(/\s+/).filter(Boolean);
  }
  if (targets.length === 0) {
    console.log('用法: node phishing.js <域名或URL> [更多域名...] [--json] [--no-rdap]');
    process.exit(2);
  }

  const results = [];
  for (const t of targets) {
    const r = await analyze(t, { rdap: !noRdap });
    if (r) results.push(r);
  }

  if (json) {
    console.log(JSON.stringify(results, null, 2));
  } else {
    console.log('');
    console.log(paint(C.bold, '钓鱼域名体检'));
    console.log(paint(C.gray, '─'.repeat(64)));
    for (const r of results) {
      const color = r.score >= 60 ? C.red : r.score >= 30 ? C.yellow : C.green;
      console.log('');
      console.log(`${paint(C.bold, r.host)}   ${paint(color + C.bold, `风险 ${r.score} · ${r.verdict}`)}`);
      if (r.unicodeHost) console.log(paint(C.yellow, `  浏览器实际显示: ${r.unicodeHost}`));
      const hits = r.signals.filter((s) => !s.neutral && s.points > 0).sort((a, b) => b.points - a.points);
      const neutral = r.signals.filter((s) => s.neutral);
      if (hits.length === 0) console.log(paint(C.green, '  未见明显仿冒特征'));
      for (const s of hits) {
        console.log(`  ${paint(C.red, '+' + String(s.points).padStart(2))}  ${s.name}`);
        console.log(paint(C.gray, `        ${s.detail}`));
      }
      for (const s of neutral) console.log(paint(C.gray, `  ok   ${s.name}: ${s.detail}`));
    }
    console.log('');
    console.log(paint(C.dim, '打分只是线索，不构成"安全/不安全"结论。要看证书、看备案、不要凭域名相似度下单付款。'));
    console.log('');
  }

  process.exit(results.some((r) => r.score >= 60) ? 1 : 0);
}

main();
