#!/usr/bin/env node
'use strict';

// 密码泄露自查 —— 本地算 SHA-1，只把前 5 位发给 HIBP，明文永远不离开本机。
// 用法:
//   node pwned.js              交互输入（不回显）
//   echo "MyPass123" | node pwned.js
//   node pwned.js --stdin

const crypto = require('crypto');

const C = {
  reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m',
  red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m',
  cyan: '\x1b[36m', gray: '\x1b[90m'
};
const COLOR = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const paint = (code, text) => (COLOR ? code + text + C.reset : text);

const COMMON = new Set([
  '123456', 'password', '12345678', 'qwerty', '123456789', '12345', '1234',
  '111111', '1234567', 'dragon', '123123', 'baseball', 'abc123', 'football',
  'monkey', 'letmein', 'shadow', 'master', '666666', 'qwertyuiop', '123321',
  'passw0rd', 'admin', 'root', 'iloveyou', 'welcome', 'sunshine', 'princess',
  'password1', 'admin123', 'woaini', 'a123456', '5201314', 'qq123456'
]);

function hiddenPrompt(question) {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) {
      resolve(null);
      return;
    }
    process.stdout.write(question);
    const stdin = process.stdin;
    const wasRaw = stdin.isRaw;
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let value = '';

    const handle = (ch) => {
      if (ch === '\r' || ch === '\n' || ch === '\u0004') {
        cleanup();
        process.stdout.write('\n');
        resolve(value);
        return;
      }
      if (ch === '\u0003') {
        cleanup();
        process.stdout.write('\n');
        process.exit(130);
      }
      if (ch === '\u007f' || ch === '\b') {
        if (value.length > 0) {
          value = value.slice(0, -1);
          process.stdout.write('\b \b');
        }
        return;
      }
      if (ch >= ' ') {
        value += ch;
        process.stdout.write('*');
      }
    };

    const onData = (chunk) => {
      for (const ch of chunk) handle(ch === '\r\n' ? '\r' : ch);
    };

    const cleanup = () => {
      stdin.removeListener('data', onData);
      stdin.setRawMode(Boolean(wasRaw));
      stdin.pause();
    };

    stdin.on('data', onData);
  });
}

function charsetSize(pw) {
  let size = 0;
  if (/[a-z]/.test(pw)) size += 26;
  if (/[A-Z]/.test(pw)) size += 26;
  if (/\d/.test(pw)) size += 10;
  if (/[^A-Za-z0-9]/.test(pw)) size += 33;
  return size || 1;
}

function strength(pw) {
  const notes = [];
  let score = 0;
  const entropy = pw.length * Math.log2(charsetSize(pw));

  if (pw.length >= 8) score += 1;
  if (pw.length >= 12) score += 1;
  if (pw.length >= 16) score += 1;
  if (pw.length < 8) notes.push('长度不足 8 位');

  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(pw)).length;
  if (classes >= 3) score += 1;
  if (classes === 1) notes.push('只用了一类字符');

  if (COMMON.has(pw.toLowerCase())) {
    notes.push('在常见弱口令清单里');
    score = 0;
  }
  if (/^(.)\1+$/.test(pw)) {
    notes.push('全部是同一个字符');
    score = 0;
  }
  if (/(012345|123456|abcdef|qwerty)/i.test(pw)) notes.push('含连续序列');
  if (/(19|20)\d{2}/.test(pw)) notes.push('含年份，容易被社工猜到');

  const labels = ['极弱', '弱', '中等', '强', '很强'];
  return {
    score: Math.min(4, score),
    label: labels[Math.min(4, score)],
    entropy,
    notes
  };
}

async function checkPwned(password) {
  const hash = crypto.createHash('sha1').update(password, 'utf8').digest('hex').toUpperCase();
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);
  const res = await fetch('https://api.pwnedpasswords.com/range/' + prefix, {
    headers: { 'add-padding': 'true', 'user-agent': 'local-pwned-check/1.0' },
    signal: AbortSignal.timeout(15000)
  });
  if (!res.ok) throw new Error(`HIBP 返回 HTTP ${res.status}`);
  const text = await res.text();
  for (const line of text.split(/\r?\n/)) {
    const [s, count] = line.split(':');
    if (s && s.trim().toUpperCase() === suffix) return { prefix, count: Number(count) || 0 };
  }
  return { prefix, count: 0 };
}

const HELP = `
密码泄露自查 —— 本地算 SHA-1，只把前 5 位发给 HIBP，明文不出本机

用法
  node pwned.js                交互输入（不回显）
  echo "MyPass123" | node pwned.js
  node pwned.js --stdin

选项
  --stdin     从标准输入读取密码（取第一行）
  -h, --help  显示本说明

说明
  需要在本地终端里交互运行，或用管道喂入。密码不会被打印，也不会写进任何文件。

退出码
  0 查询完成   2 没有读到密码   3 网络查询失败（强度评估仍会打印）
`;

async function main() {
  const args = process.argv.slice(2);
  const forceStdin = args.includes('--stdin');
  if (args.includes('-h') || args.includes('--help')) {
    console.log(HELP);
    return;
  }

  let password = null;

  if (forceStdin || !process.stdin.isTTY) {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    password = Buffer.concat(chunks).toString('utf8').split(/\r?\n/)[0];
  } else {
    console.log('');
    console.log(paint(C.bold, '密码泄露自查'));
    console.log(paint(C.gray, '─'.repeat(64)));
    console.log(paint(C.dim, '输入时不回显。明文只在本机内存里，网络上只发送 SHA-1 的前 5 位。'));
    console.log('');
    password = await hiddenPrompt('密码  ');
    if (password === null) password = '';
  }

  if (!password) {
    console.error(paint(C.red, '没有读到密码。'));
    process.exit(2);
  }

  const s = strength(password);
  const color = s.score >= 3 ? C.green : s.score >= 2 ? C.yellow : C.red;

  console.log('');
  console.log(`长度     ${password.length} 位    字符集 ${charsetSize(password)}`);
  console.log(`熵估算   ${s.entropy.toFixed(1)} bits`);
  console.log(`强度     ${paint(color + C.bold, s.label)}`);
  if (s.notes.length) console.log(paint(C.yellow, `提醒     ${s.notes.join('；')}`));
  console.log('');

  let result;
  try {
    result = await checkPwned(password);
  } catch (err) {
    console.error(paint(C.yellow, `查询失败：${err.message}`));
    console.error(paint(C.dim, '（HIBP 需要联网。离线时这一段跳过，上面的强度评估仍然有效。）'));
    process.exit(3);
  }

  if (result.count === 0) {
    console.log(paint(C.green, '泄露记录  没有在公开泄露库中找到这个密码。'));
  } else {
    console.log(paint(C.red + C.bold, `泄露记录  出现 ${result.count.toLocaleString('en-US')} 次`));
    console.log(paint(C.red, '           这不是"可能"，是已经在公开的字典里了 —— 所有用它的账号都要换。'));
  }
  console.log(paint(C.gray, `           SHA-1 前缀 ${result.prefix}（只有这 5 位离开过本机）`));
  console.log('');
}

main();
