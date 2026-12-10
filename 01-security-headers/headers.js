#!/usr/bin/env node
'use strict';

// 网站安全头体检器 —— 抓取响应头，逐项打分，给出可执行的修复建议。
// 用法: node headers.js https://example.com [--json] [--min 80]

const C = {
  reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m',
  red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m',
  cyan: '\x1b[36m', gray: '\x1b[90m'
};
const COLOR = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const paint = (code, text) => (COLOR ? code + text + C.reset : text);

const UA = 'Mozilla/5.0 (compatible; security-headers-check/1.0)';

async function probe(target) {
  const started = Date.now();
  let res;
  try {
    res = await fetch(target, {
      redirect: 'follow',
      headers: { 'user-agent': UA, accept: 'text/html,*/*' },
      signal: AbortSignal.timeout(20000)
    });
  } catch (err) {
    throw new Error(`无法连接 ${target}: ${err.message}`);
  }
  const headers = {};
  res.headers.forEach((value, key) => {
    headers[key] = headers[key] ? headers[key] + ', ' + value : value;
  });
  const cookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  let body = '';
  try {
    body = (await res.text()).slice(0, 400000);
  } catch {
    body = '';
  }
  return {
    status: res.status,
    finalUrl: res.url || target,
    headers,
    cookies,
    body,
    elapsed: Date.now() - started
  };
}

function metaCsp(body) {
  const tag = body.match(/<meta[^>]+http-equiv=["']?content-security-policy["']?[^>]*>/i);
  if (!tag) return '';
  const content = tag[0].match(/content=("([^"]*)"|'([^']*)'|([^\s>]+))/i);
  return content ? content[2] || content[3] || content[4] || '' : '';
}

function cspDirective(csp, name) {
  const parts = csp.split(';').map((s) => s.trim());
  const hit = parts.find((p) => p.toLowerCase().startsWith(name.toLowerCase() + ' '));
  return hit ? hit.slice(name.length).trim() : null;
}

const checks = [
  {
    id: 'https',
    weight: 15,
    title: 'HTTPS 传输',
    run: (ctx) =>
      ctx.finalUrl.startsWith('https://')
        ? { status: 'pass', detail: '最终地址走 HTTPS' }
        : { status: 'fail', detail: '最终地址仍是明文 HTTP', fix: '全站启用 HTTPS，并把 HTTP 301 到 HTTPS' }
  },
  {
    id: 'hsts',
    weight: 12,
    title: 'HSTS 强制 HTTPS',
    run: (ctx) => {
      const h = ctx.headers['strict-transport-security'];
      if (!h) return { status: 'fail', detail: '缺少 Strict-Transport-Security', fix: 'Strict-Transport-Security: max-age=31536000; includeSubDomains' };
      const age = Number((h.match(/max-age=(\d+)/i) || [])[1] || 0);
      const sub = /includeSubDomains/i.test(h);
      if (age < 15552000) return { status: 'warn', detail: `max-age 只有 ${age} 秒（建议 ≥ 15552000）`, fix: '把 max-age 提到 31536000 秒' };
      return { status: sub ? 'pass' : 'warn', detail: `max-age=${age}${sub ? '，含子域' : '，未含子域'}`, fix: sub ? undefined : '补上 includeSubDomains' };
    }
  },
  {
    id: 'csp',
    weight: 20,
    title: '内容安全策略 CSP',
    run: (ctx) => {
      const header = ctx.headers['content-security-policy'] || '';
      const meta = metaCsp(ctx.body);
      const csp = header || meta;
      if (!csp) return { status: 'fail', detail: '没有 CSP，XSS 几乎没有第二道防线', fix: "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'" };
      const source = header ? '响应头' : '<meta> 标签';
      const problems = [];
      const script = cspDirective(csp, 'script-src') || cspDirective(csp, 'default-src');
      if (!script) problems.push('缺少 script-src');
      if (script && /'unsafe-inline'/i.test(script)) problems.push("script-src 含 'unsafe-inline'");
      if (script && /'unsafe-eval'/i.test(script)) problems.push("script-src 含 'unsafe-eval'");
      if (/(^|[\s;])\*([\s;]|$)/.test(script || csp)) problems.push('允许通配符来源 *');
      if (!cspDirective(csp, 'object-src')) problems.push('缺少 object-src');
      if (problems.length === 0) return { status: 'pass', detail: `存在 CSP（${source}），无危险指令` };
      if (problems.length === 1 && problems[0] !== '允许通配符来源 *') return { status: 'warn', detail: `CSP 存在（${source}）但 ${problems[0]}`, fix: '收紧 script-src，去掉 unsafe-* 与外链通配' };
      return { status: 'fail', detail: `CSP 存在（${source}）但仍有问题：${problems.join('；')}`, fix: '收紧 script-src，去掉 unsafe-* 与外链通配' };
    }
  },
  {
    id: 'nosniff',
    weight: 8,
    title: 'MIME 嗅探防护',
    run: (ctx) =>
      (ctx.headers['x-content-type-options'] || '').toLowerCase().includes('nosniff')
        ? { status: 'pass', detail: 'nosniff 已启用' }
        : { status: 'fail', detail: '缺少 X-Content-Type-Options', fix: 'X-Content-Type-Options: nosniff' }
  },
  {
    id: 'framing',
    weight: 10,
    title: '点击劫持防护',
    run: (ctx) => {
      const xfo = (ctx.headers['x-frame-options'] || '').toUpperCase();
      const csp = ctx.headers['content-security-policy'] || metaCsp(ctx.body);
      const ancestors = csp ? cspDirective(csp, 'frame-ancestors') : null;
      if (xfo.includes('DENY') || (ancestors && ancestors.includes("'none'"))) return { status: 'pass', detail: 'DENY / frame-ancestors none' };
      if (xfo.includes('SAMEORIGIN') || ancestors) return { status: 'warn', detail: xfo ? xfo : '仅 frame-ancestors 限制', fix: '优先用 CSP frame-ancestors 精确控制允许嵌入的源' };
      return { status: 'fail', detail: '既无 X-Frame-Options 也无 frame-ancestors', fix: "Content-Security-Policy: frame-ancestors 'none'" };
    }
  },
  {
    id: 'referrer',
    weight: 6,
    title: 'Referrer 策略',
    run: (ctx) => {
      const v = (ctx.headers['referrer-policy'] || '').toLowerCase();
      if (!v) return { status: 'fail', detail: '缺少 Referrer-Policy，URL 里的敏感参数可能外泄', fix: 'Referrer-Policy: strict-origin-when-cross-origin' };
      if (v.includes('unsafe-url') || v.includes('no-referrer-when-downgrade')) return { status: 'warn', detail: `策略偏宽松：${v}`, fix: '改为 strict-origin-when-cross-origin' };
      return { status: 'pass', detail: v };
    }
  },
  {
    id: 'permissions',
    weight: 5,
    title: '浏览器特性权限',
    run: (ctx) =>
      ctx.headers['permissions-policy']
        ? { status: 'pass', detail: ctx.headers['permissions-policy'].slice(0, 80) }
        : { status: 'warn', detail: '未限制摄像头/麦克风/定位等特性', fix: 'Permissions-Policy: geolocation=(), microphone=(), camera=()' }
  },
  {
    id: 'cookies',
    weight: 10,
    title: 'Cookie 安全属性',
    run: (ctx) => {
      if (ctx.cookies.length === 0) return { status: 'pass', detail: '本次响应未下发 Cookie' };
      const bad = [];
      for (const raw of ctx.cookies) {
        const name = raw.split('=')[0].trim();
        if (!/;\s*secure/i.test(raw)) bad.push(`${name} 缺 Secure`);
        if (!/;\s*httponly/i.test(raw)) bad.push(`${name} 缺 HttpOnly`);
        if (!/;\s*samesite/i.test(raw)) bad.push(`${name} 缺 SameSite`);
      }
      if (bad.length === 0) return { status: 'pass', detail: `${ctx.cookies.length} 个 Cookie 属性齐全` };
      return { status: 'fail', detail: bad.join('；'), fix: '会话 Cookie 加 Secure; HttpOnly; SameSite=Lax' };
    }
  },
  {
    id: 'leak',
    weight: 6,
    title: '服务器信息泄露',
    run: (ctx) => {
      const leaks = [];
      const server = ctx.headers.server || '';
      if (/\d+\.\d+/.test(server)) leaks.push(`Server 暴露版本: ${server}`);
      for (const key of ['x-powered-by', 'x-aspnet-version', 'x-generator']) {
        if (ctx.headers[key]) leaks.push(`${key}: ${ctx.headers[key]}`);
      }
      if (leaks.length === 0) return { status: 'pass', detail: '未暴露具体版本号' };
      return { status: 'warn', detail: leaks.join('；'), fix: '网关层隐藏或统一改写这些响应头' };
    }
  },
  {
    id: 'cors',
    weight: 8,
    title: 'CORS 开放度',
    run: (ctx) => {
      const origin = ctx.headers['access-control-allow-origin'];
      if (!origin) return { status: 'pass', detail: '未开启跨域读取' };
      if (origin === '*' && /true/i.test(ctx.headers['access-control-allow-credentials'] || '')) {
        return { status: 'fail', detail: '通配来源 + 允许携带凭据，高危组合', fix: '改为白名单精确匹配，绝不与 credentials 同用 *' };
      }
      if (origin === '*') return { status: 'warn', detail: '允许任意来源读取', fix: '确认接口确为公开数据，否则改为域名白名单' };
      return { status: 'pass', detail: `白名单来源: ${origin}` };
    }
  }
];

function grade(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'E';
}

function scoreOf(results) {
  let earned = 0;
  for (const r of results) {
    if (r.status === 'pass') earned += r.weight;
    else if (r.status === 'warn') earned += r.weight * 0.5;
  }
  return Math.round(earned);
}

const ICON = { pass: { ch: 'PASS', color: C.green }, warn: { ch: 'WARN', color: C.yellow }, fail: { ch: 'FAIL', color: C.red } };

function printReport(ctx, results, total) {
  const line = '─'.repeat(64);
  console.log('');
  console.log(paint(C.bold, '网站安全头体检'));
  console.log(paint(C.gray, line));
  console.log(`目标   ${ctx.finalUrl}`);
  console.log(`状态   HTTP ${ctx.status}   耗时 ${ctx.elapsed}ms`);
  const g = grade(total);
  const color = total >= 75 ? C.green : total >= 40 ? C.yellow : C.red;
  console.log(`得分   ${paint(color + C.bold, total + ' / 100')}  ${paint(color + C.bold, '评级 ' + g)}`);
  for (const bucket of ['fail', 'warn', 'pass']) {
    const list = results.filter((r) => r.status === bucket);
    if (list.length === 0) continue;
    console.log('');
    const label = { pass: '通过', warn: '待改进', fail: '未通过' }[bucket];
    console.log(paint(C.bold, label) + paint(C.dim, `  ${list.length} 项`));
    for (const r of list) {
      const meta = ICON[r.status];
      const tag = paint(meta.color, `[${meta.ch}]`.padEnd(6));
      console.log(` ${tag} ${String(r.weight).padStart(2)}分  ${r.title}`);
      console.log(paint(C.gray, `        ${r.detail}`));
      if (r.fix) console.log(paint(C.cyan, `        建议 → ${r.fix}`));
    }
  }
  console.log('');
}

const HELP = `
网站安全头体检器 —— 抓响应头，十项加权打分，逐条给出修复配置

用法
  node headers.js <域名或URL> [选项]

选项
  --json          以 JSON 输出，便于接入流水线
  --min <分数>    低于该分数时退出码为 1（默认不检查）
  -h, --help      显示本说明

示例
  node headers.js example.com
  node headers.js https://github.com
  node headers.js example.com --min 80

退出码
  0 正常   1 低于 --min 阈值   2 参数错误或连接失败
`;

async function main() {
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const minIndex = args.indexOf('--min');
  const min = minIndex >= 0 ? Number(args[minIndex + 1]) : null;
  const target = args.find((a, i) => !a.startsWith('--') && args[i - 1] !== '--min');

  if (args.includes('-h') || args.includes('--help')) {
    console.log(HELP);
    return;
  }

  if (!target) {
    console.log(HELP);
    process.exit(2);
  }
  const url = /^https?:\/\//i.test(target) ? target : 'https://' + target;

  let ctx;
  try {
    ctx = await probe(url);
  } catch (err) {
    console.error(paint(C.red, err.message));
    process.exit(2);
  }

  const results = checks.map((c) => {
    let r;
    try {
      r = c.run(ctx);
    } catch (err) {
      r = { status: 'warn', detail: '检查执行异常: ' + err.message };
    }
    return { id: c.id, title: c.title, weight: c.weight, ...r };
  });
  const total = scoreOf(results);

  if (json) {
    console.log(JSON.stringify({ target: url, finalUrl: ctx.finalUrl, status: ctx.status, score: total, grade: grade(total), checks: results }, null, 2));
  } else {
    printReport(ctx, results, total);
  }

  if (min !== null && total < min) {
    console.error(paint(C.red, `得分 ${total} 低于阈值 ${min}`));
    process.exit(1);
  }
}

main();
