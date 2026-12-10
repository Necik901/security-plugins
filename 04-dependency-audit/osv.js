#!/usr/bin/env node
'use strict';

// 依赖漏洞看板 —— 读 lock 文件，查 OSV 漏洞库，按严重性列出漏洞和最小修复版本。
// 用法:
//   node osv.js [项目目录或 lock 文件路径] [--json] [--min-severity high]

const fs = require('fs');
const path = require('path');

const C = {
  reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m',
  red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m',
  cyan: '\x1b[36m', gray: '\x1b[90m'
};
const COLOR = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const paint = (code, text) => (COLOR ? code + text + C.reset : text);

const OSV_BATCH = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN = 'https://api.osv.dev/v1/vulns/';
const RANK = { critical: 0, high: 1, moderate: 2, low: 3, unknown: 4 };
const COLOR_OF = { critical: C.red, high: C.red, moderate: C.yellow, low: C.gray, unknown: C.gray };

function cmpVersion(a, b) {
  const norm = (v) => String(v).replace(/^v/, '').split(/[-+]/)[0].split('.').map((n) => Number(n) || 0);
  const pa = norm(a);
  const pb = norm(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i += 1) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x !== y) return x - y;
  }
  return 0;
}

function detect(file) {
  const base = path.basename(file);
  if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') return 'npm';
  if (/^requirements.*\.txt$/.test(base)) return 'pypi';
  if (base === 'yarn.lock') return 'yarn';
  return null;
}

function parseNpmLock(file) {
  const lock = JSON.parse(fs.readFileSync(file, 'utf8'));
  const deps = [];
  if (lock.packages) {
    for (const [key, meta] of Object.entries(lock.packages)) {
      if (!key) continue;
      if (!meta || meta.link) continue;
      if (!meta.version) continue;
      const name = meta.name || key.slice(key.lastIndexOf('node_modules/') + 13);
      deps.push({ name, version: meta.version, ecosystem: 'npm' });
    }
  } else if (lock.dependencies) {
    const walk = (obj) => {
      for (const [name, meta] of Object.entries(obj)) {
        if (meta && meta.version) deps.push({ name, version: meta.version, ecosystem: 'npm' });
        if (meta && meta.dependencies) walk(meta.dependencies);
      }
    };
    walk(lock.dependencies);
  }
  return deps;
}

function parseRequirements(file) {
  const deps = [];
  const skipped = [];
  for (const raw of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const line = raw.split('#')[0].trim();
    if (!line || line.startsWith('-')) continue;
    const m = line.match(/^([A-Za-z0-9_.\-\[\]]+)\s*==\s*([^\s;]+)/);
    if (m) deps.push({ name: m[1].replace(/\[.*$/, ''), version: m[2], ecosystem: 'PyPI' });
    else skipped.push(line);
  }
  return { deps, skipped };
}

function parseYarnLock(file) {
  const deps = [];
  const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
  let name = null;
  let version = null;
  for (const line of lines) {
    if (/^\S.*:$/.test(line)) {
      if (name && version) deps.push({ name, version, ecosystem: 'npm' });
      const spec = line.replace(/^"?(.+?)"?:\s*$/, '$1');
      name = spec.split('@')[0].replace(/^@/, '@');
      if (spec.includes('@') && !name.startsWith('@')) name = spec.slice(0, spec.lastIndexOf('@'));
      version = null;
    } else if (/^\s+version\s+"?([^"]+)"?/.test(line)) {
      version = line.match(/version\s+"?([^"]+)"?/)[1];
    }
  }
  if (name && version) deps.push({ name, version, ecosystem: 'npm' });
  return deps;
}

async function fetchJson(url, options, retries = 2) {
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      const res = await fetch(url, { ...options, signal: AbortSignal.timeout(30000) });
      if (res.status === 429 && attempt < retries) {
        await new Promise((r) => setTimeout(r, 1500 * (attempt + 1)));
        continue;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    } catch (err) {
      if (attempt === retries) throw err;
      await new Promise((r) => setTimeout(r, 800));
    }
  }
  return null;
}

async function queryBatch(queries) {
  const out = [];
  for (let i = 0; i < queries.length; i += 100) {
    const chunk = queries.slice(i, i + 100);
    const body = { queries: chunk.map((q) => ({ package: { name: q.name, ecosystem: q.ecosystem }, version: q.version })) };
    const json = await fetchJson(OSV_BATCH, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    const results = (json && json.results) || [];
    for (let k = 0; k < chunk.length; k += 1) {
      const vulns = (results[k] && results[k].vulns) || [];
      out.push(vulns.map((v) => v.id));
    }
    if (process.stderr.isTTY) {
      process.stderr.write(paint(C.gray, `  已查询 ${Math.min(i + 100, queries.length)}/${queries.length} 个包\r`));
    }
  }
  if (process.stderr.isTTY) process.stderr.write(' '.repeat(60) + '\r');
  return out;
}

async function loadVuln(id, cache) {
  if (cache.has(id)) return cache.get(id);
  const data = await fetchJson(OSV_VULN + encodeURIComponent(id));
  cache.set(id, data);
  return data;
}

function severityOf(vuln) {
  const dbSeverity = vuln.database_specific && vuln.database_specific.severity;
  if (dbSeverity) {
    const s = String(dbSeverity).toLowerCase();
    if (RANK[s] !== undefined) return s;
  }
  const cvss = (vuln.severity || []).find((s) => /CVSS/i.test(s.type));
  if (cvss && cvss.score) {
    const m = cvss.score.match(/\/E:/);
    return 'unknown';
  }
  return 'unknown';
}

function fixVersionFor(vuln, dep) {
  const candidates = [];
  for (const affected of vuln.affected || []) {
    const pkg = affected.package || {};
    if (pkg.name && pkg.name.toLowerCase() !== dep.name.toLowerCase()) continue;
    if (pkg.ecosystem && dep.ecosystem && pkg.ecosystem.toLowerCase() !== dep.ecosystem.toLowerCase()) continue;
    for (const range of affected.ranges || []) {
      for (const event of range.events || []) {
        if (event.fixed && cmpVersion(event.fixed, dep.version) > 0) candidates.push(event.fixed);
      }
    }
    if (affected.versions) {
      const next = affected.versions.find((v) => cmpVersion(v, dep.version) > 0);
      if (next) candidates.push(next);
    }
  }
  if (candidates.length === 0) return null;
  return candidates.sort(cmpVersion)[0];
}

function locateInput(arg) {
  const target = path.resolve(arg || '.');
  if (fs.existsSync(target) && fs.statSync(target).isFile()) return target;
  const names = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'requirements.txt'];
  for (const n of names) {
    const p = path.join(target, n);
    if (fs.existsSync(p)) return p;
  }
  const reqs = fs.readdirSync(target).filter((f) => /^requirements.*\.txt$/.test(f));
  if (reqs.length) return path.join(target, reqs[0]);
  return null;
}

const HELP = `
依赖漏洞看板 —— 读 lock 文件，查 OSV 漏洞库，按严重性列出漏洞与最小修复版本

用法
  node osv.js [项目目录 | lock 文件路径] [选项]

选项
  --json                  以 JSON 输出
  --min-severity <级别>   只显示该级别及以上: critical | high | moderate | low
  -h, --help              显示本说明

支持的清单
  package-lock.json  npm-shrinkwrap.json  yarn.lock  requirements*.txt（只认 == 固定版本）

示例
  node osv.js
  node osv.js ./app
  node osv.js ./app --min-severity high
  node osv.js package-lock.json --json

退出码
  0 没有严重/高危   1 存在严重或高危   2 找不到或无法解析清单
`;

async function main() {
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const minIdx = args.indexOf('--min-severity');
  const minSeverity = minIdx >= 0 ? args[minIdx + 1] : null;
  const inputArg = args.find((a, i) => !a.startsWith('--') && args[i - 1] !== '--min-severity');

  if (args.includes('-h') || args.includes('--help')) {
    console.log(HELP);
    return;
  }

  const file = locateInput(inputArg);
  if (!file) {
    console.error(paint(C.red, '没找到 package-lock.json / yarn.lock / requirements.txt，请指定路径。'));
    process.exit(2);
  }
  const kind = detect(file);
  if (!kind) {
    console.error(paint(C.red, `不支持的文件: ${path.basename(file)}`));
    process.exit(2);
  }

  let deps = [];
  let skipped = [];
  if (kind === 'npm') deps = parseNpmLock(file);
  else if (kind === 'pypi') ({ deps, skipped } = parseRequirements(file));
  else if (kind === 'yarn') deps = parseYarnLock(file);

  const seen = new Set();
  deps = deps.filter((d) => {
    const key = d.name + '@' + d.version;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  if (!json) {
    console.log('');
    console.log(paint(C.bold, '依赖漏洞看板'));
    console.log(paint(C.gray, '─'.repeat(64)));
    console.log(`清单    ${file.replace(process.cwd() + path.sep, '')}  (${kind})`);
    console.log(`依赖    ${deps.length} 个唯一版本`);
    if (skipped.length) console.log(paint(C.yellow, `跳过    ${skipped.length} 行非固定版本，无法精确匹配`));
    console.log('');
  }

  const idsPerDep = await queryBatch(deps);
  const idSet = new Set();
  idsPerDep.forEach((ids) => ids.forEach((id) => idSet.add(id)));

  const cache = new Map();
  const idList = [...idSet];
  const queue = [...idList];
  const workers = Array.from({ length: 6 }, async () => {
    while (queue.length) {
      const id = queue.shift();
      try {
        await loadVuln(id, cache);
      } catch {
        cache.set(id, null);
      }
    }
  });
  await Promise.all(workers);

  const findings = [];
  for (let i = 0; i < deps.length; i += 1) {
    const dep = deps[i];
    for (const id of idsPerDep[i]) {
      const vuln = cache.get(id);
      if (!vuln) continue;
      const severity = severityOf(vuln);
      findings.push({
        package: dep.name,
        version: dep.version,
        ecosystem: dep.ecosystem,
        id,
        aliases: (vuln.aliases || []).filter((a) => /^CVE-/.test(a)).slice(0, 2),
        severity,
        summary: (vuln.summary || (vuln.details || '').split('\n')[0] || '').slice(0, 110),
        fix: fixVersionFor(vuln, dep)
      });
    }
  }

  const threshold = minSeverity ? RANK[minSeverity.toLowerCase()] ?? 4 : 4;
  const visible = findings.filter((f) => RANK[f.severity] <= threshold);
  visible.sort((a, b) => RANK[a.severity] - RANK[b.severity] || a.package.localeCompare(b.package));

  if (json) {
    console.log(JSON.stringify({ lockfile: file, totalDeps: deps.length, findings: visible }, null, 2));
  } else {
    const counts = ['critical', 'high', 'moderate', 'low', 'unknown']
      .map((s) => ({ s, n: visible.filter((f) => f.severity === s).length }))
      .filter((x) => x.n > 0);
    if (visible.length === 0) {
      console.log(paint(C.green, `这 ${deps.length} 个依赖里，没有在 OSV 查到已知漏洞。`));
    } else {
      console.log(`结果    ${paint(C.bold, String(visible.length))} 条   ${counts.map((x) => `${x.s} ${x.n}`).join('   ')}`);
      console.log('');
      let lastPkg = null;
      for (const f of visible) {
        const tag = paint(COLOR_OF[f.severity], f.severity.toUpperCase().padEnd(8));
        if (f.package !== lastPkg) {
          console.log(paint(C.bold, `${f.package}@${f.version}`));
          lastPkg = f.package;
        }
        console.log(`  ${tag} ${f.id}${f.aliases.length ? '  ' + f.aliases.join(',') : ''}`);
        console.log(paint(C.gray, `           ${f.summary}`));
        console.log(f.fix ? paint(C.cyan, `           升到 ${f.fix} 及以上`) : paint(C.yellow, '           暂无已知修复版本'));
      }
    }
    console.log('');
    console.log(paint(C.dim, '数据来源: OSV.dev（聚合 GHSA / PyPA / RustSec 等）。只反映"已知"漏洞。'));
    console.log('');
  }

  const bad = visible.filter((f) => f.severity === 'critical' || f.severity === 'high').length;
  process.exit(bad > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error(paint(C.red, '执行失败: ' + err.message));
  process.exit(2);
});
