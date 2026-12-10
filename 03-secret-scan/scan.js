#!/usr/bin/env node
'use strict';

// 敏感信息扫描器 —— 扫代码目录或 git 提交历史，找硬编码密钥、私钥、证件号。
// 用法:
//   node scan.js <目录>               扫当前文件
//   node scan.js <目录> --git         追加扫描完整提交历史
//   node scan.js <目录> --json        机器可读输出

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const C = {
  reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m',
  red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m',
  cyan: '\x1b[36m', gray: '\x1b[90m'
};
const COLOR = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const paint = (code, text) => (COLOR ? code + text + C.reset : text);

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const SEVERITY_COLOR = { critical: C.red, high: C.red, medium: C.yellow, low: C.gray };
const SEVERITY_LABEL = { critical: '严重', high: '高危', medium: '中危', low: '低危' };

const PLACEHOLDER = /^(your|my|test|demo|example|sample|fake|dummy|xxx+|changeme|change_me|placeholder|todo|none|null|undefined|redacted|\*+|\.\.\.)$/i;

function isPlaceholder(value) {
  const v = value.trim();
  if (v.length < 8) return true;
  if (PLACEHOLDER.test(v)) return true;
  return /(your|my)_?(api|secret|token|key|password)/i.test(v) || /^<.*>$/.test(v) || /process\.env|os\.environ|\$\{/.test(v);
}

function shannon(str) {
  const freq = new Map();
  for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function validChinaId(id) {
  const weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
  const codes = '10X98765432';
  let sum = 0;
  for (let i = 0; i < 17; i += 1) sum += Number(id[i]) * weights[i];
  return codes[sum % 11] === id[17].toUpperCase();
}

const rules = [
  { id: 'private-key', name: '私钥文件内容', severity: 'critical', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { id: 'aws-ak', name: 'AWS Access Key', severity: 'critical', re: /\b(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16}\b/g },
  { id: 'aws-sk', name: 'AWS Secret Key', severity: 'critical', re: /aws.{0,24}?['"][A-Za-z0-9/+=]{40}['"]/gi },
  { id: 'github-token', name: 'GitHub Token', severity: 'critical', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g },
  { id: 'slack-token', name: 'Slack Token', severity: 'critical', re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { id: 'google-api', name: 'Google API Key', severity: 'high', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'stripe-key', name: 'Stripe Key', severity: 'critical', re: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b/g },
  { id: 'aliyun-ak', name: '阿里云 AccessKey', severity: 'high', re: /\bLTAI[A-Za-z0-9]{12,20}\b/g },
  { id: 'tencent-ak', name: '腾讯云 SecretId', severity: 'high', re: /\bAKID[A-Za-z0-9]{32,40}\b/g },
  { id: 'jwt', name: 'JWT 令牌', severity: 'medium', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  {
    id: 'generic-secret',
    name: '疑似硬编码密钥',
    severity: 'medium',
    re: /(?:api[_-]?key|secret|token|passwd|password|access[_-]?key|private[_-]?key)\s*[:=]\s*['"]([A-Za-z0-9_\-./+=]{12,})['"]/gi,
    valueGroup: 1
  },
  {
    id: 'china-id',
    name: '身份证号',
    severity: 'high',
    re: /\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b/g,
    validate: validChinaId
  },
  { id: 'china-phone', name: '手机号', severity: 'low', re: /(?<!\d)1[3-9]\d{9}(?!\d)/g },
  {
    id: 'high-entropy',
    name: '高熵字符串',
    severity: 'medium',
    re: /['"]([A-Za-z0-9+/=_-]{24,})['"]/g,
    valueGroup: 1,
    validate: (v) => shannon(v) >= 4.4 && /[A-Z]/.test(v) && /[a-z]/.test(v) && /\d/.test(v) && !/^[a-z]+$/i.test(v)
  }
];

function mask(value) {
  if (value.length <= 10) return value.slice(0, 2) + '*'.repeat(Math.max(3, value.length - 3));
  return value.slice(0, 4) + '*'.repeat(6) + value.slice(-3);
}

function scanLine(line, file, lineNo, origin, out) {
  for (const rule of rules) {
    rule.re.lastIndex = 0;
    let m;
    while ((m = rule.re.exec(line)) !== null) {
      const raw = rule.valueGroup ? m[rule.valueGroup] : m[0];
      if (!raw) continue;
      if (rule.valueGroup && isPlaceholder(raw)) continue;
      if (rule.validate && !rule.validate(raw)) continue;
      if (rule.id === 'high-entropy') {
        const lower = line.toLowerCase();
        if (lower.includes('import ') || lower.includes('require(') || lower.includes('hash') || lower.includes('sha256')) continue;
      }
      out.push({
        file,
        line: lineNo,
        origin,
        rule: rule.name,
        id: rule.id,
        severity: rule.severity,
        masked: mask(raw)
      });
      if (m[0].length === 0) break;
    }
  }
}

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.svn', '.hg', 'dist', 'build', 'out', 'output',
  'vendor', '__pycache__', '.venv', 'venv', 'env', '.next', '.nuxt', '.cache',
  'coverage', '.idea', '.vscode', 'target', 'bin', 'obj', '.gradle', '.terraform'
]);

const SKIP_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.svgz',
  '.zip', '.gz', '.tar', '.rar', '.7z', '.pdf', '.exe', '.dll', '.so',
  '.woff', '.woff2', '.ttf', '.eot', '.mp4', '.mp3', '.wav', '.mov',
  '.class', '.jar', '.pyc', '.lockb', '.wasm'
]);

const MAX_BYTES = 2 * 1024 * 1024;

function looksBinary(buf) {
  const n = Math.min(buf.length, 8192);
  for (let i = 0; i < n; i += 1) if (buf[i] === 0) return true;
  return false;
}

function walk(dir, findings, count) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return count;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      count = walk(full, findings, count);
      continue;
    }
    if (!entry.isFile()) continue;
    if (SKIP_EXT.has(path.extname(entry.name).toLowerCase())) continue;
    let stat;
    try {
      stat = fs.statSync(full);
    } catch {
      continue;
    }
    if (stat.size > MAX_BYTES) continue;
    let buf;
    try {
      buf = fs.readFileSync(full);
    } catch {
      continue;
    }
    if (looksBinary(buf)) continue;
    count += 1;
    const text = buf.toString('utf8');
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      if (lines[i].length > 4000) continue;
      scanLine(lines[i], full, i + 1, 'working-tree', findings);
    }
  }
  return count;
}

function scanGit(dir, findings) {
  let diff = '';
  try {
    diff = execFileSync('git', ['-C', dir, 'log', '--all', '-p', '--no-color', '--unified=0', '--format=commit %H'], {
      maxBuffer: 512 * 1024 * 1024,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore']
    });
  } catch {
    return { ok: false, reason: '不是 git 仓库，或 git 不可用' };
  }
  let commit = '';
  let file = '';
  let lineNo = 0;
  let added = 0;
  for (const line of diff.split('\n')) {
    if (line.startsWith('commit ')) {
      commit = line.slice(7, 15);
      continue;
    }
    if (line.startsWith('diff --git ')) {
      const m = line.match(/ b\/(.+)$/);
      file = m ? m[1] : '';
      continue;
    }
    if (line.startsWith('@@')) {
      const m = line.match(/\+(\d+)/);
      lineNo = m ? Number(m[1]) : 0;
      continue;
    }
    if (line.startsWith('+') && !line.startsWith('+++')) {
      added += 1;
      scanLine(line.slice(1), file, lineNo, commit, findings);
      lineNo += 1;
    }
  }
  return { ok: true, commits: commit ? true : false, added };
}

function dedupe(findings) {
  const best = new Map();
  for (const f of findings) {
    const key = `${f.origin}|${f.file}|${f.line}|${f.masked}`;
    const prev = best.get(key);
    if (!prev || SEVERITY_RANK[f.severity] < SEVERITY_RANK[prev.severity]) best.set(key, f);
  }
  return [...best.values()];
}

const HELP = `
敏感信息扫描器 —— 扫代码目录与 git 提交历史，找硬编码密钥和敏感信息

用法
  node scan.js [目录] [选项]

选项
  --git       追加扫描完整提交历史（目录需是 git 仓库）
  --json      以 JSON 输出
  --quiet     不打印报告，只看退出码
  -h, --help  显示本说明

示例
  node scan.js .
  node scan.js . --git
  node scan.js ~/work/api --json > findings.json

退出码
  0 没有严重/高危命中   1 存在严重或高危命中   2 路径或参数错误
`;

function main() {
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const quiet = args.includes('--quiet');
  const wantGit = args.includes('--git');
  const dirArg = args.find((a) => !a.startsWith('--'));
  const root = path.resolve(dirArg || '.');

  if (args.includes('-h') || args.includes('--help')) {
    console.log(HELP);
    return;
  }

  if (!fs.existsSync(root)) {
    console.error(paint(C.red, `目录不存在: ${root}`));
    process.exit(2);
  }

  const findings = [];
  const started = Date.now();
  const files = walk(root, findings, 0);
  let gitInfo = null;
  if (wantGit) gitInfo = scanGit(root, findings);

  const all = dedupe(findings).sort((a, b) => {
    const bySeverity = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (bySeverity !== 0) return bySeverity;
    return a.file.localeCompare(b.file) || a.line - b.line;
  });

  if (json) {
    console.log(JSON.stringify({
      root,
      filesScanned: files,
      git: gitInfo,
      elapsedMs: Date.now() - started,
      summary: {
        critical: all.filter((f) => f.severity === 'critical').length,
        high: all.filter((f) => f.severity === 'high').length,
        medium: all.filter((f) => f.severity === 'medium').length,
        low: all.filter((f) => f.severity === 'low').length
      },
      findings: all
    }, null, 2));
  } else if (!quiet) {
    console.log('');
    console.log(paint(C.bold, '敏感信息扫描'));
    console.log(paint(C.gray, '─'.repeat(64)));
    console.log(`目录    ${root}`);
    console.log(`文件    ${files} 个${gitInfo && gitInfo.ok ? `，另扫 git 历史新增行 ${gitInfo.added}` : ''}`);
    if (gitInfo && !gitInfo.ok) console.log(paint(C.yellow, `git     ${gitInfo.reason}`));
    console.log(`耗时    ${Date.now() - started}ms`);
    console.log('');

    if (all.length === 0) {
      console.log(paint(C.green, '没有发现硬编码密钥或敏感个人信息。'));
      console.log('');
    } else {
      const counts = ['critical', 'high', 'medium', 'low']
        .map((s) => `${SEVERITY_LABEL[s]} ${all.filter((f) => f.severity === s).length}`)
        .join('   ');
      console.log(`命中    ${paint(C.bold, String(all.length))} 处   ${counts}`);
      console.log('');
      for (const f of all) {
        const tag = paint(SEVERITY_COLOR[f.severity], SEVERITY_LABEL[f.severity]);
        const where = f.origin === 'working-tree' ? `${f.file}:${f.line}` : `${f.file}:${f.line} @${f.origin}`;
        console.log(`${tag}  ${f.rule}`);
        console.log(paint(C.gray, `      ${where}`));
        console.log(`      ${paint(C.cyan, f.masked)}`);
      }
      console.log('');
      console.log(paint(C.dim, '提示：命中只是线索，请人工确认。确认是真实密钥后立刻轮换，而不是只删掉这行代码。'));
      console.log('');
    }
  }

  const bad = all.filter((f) => f.severity === 'critical' || f.severity === 'high').length;
  process.exit(bad > 0 ? 1 : 0);
}

main();
