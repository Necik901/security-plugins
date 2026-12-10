#!/usr/bin/env node
'use strict';

// 本地密码库 —— 主密码经 scrypt 派生，AES-256-GCM 加密，单文件存储，不联网。
// 用法:
//   node vault.js init
//   node vault.js add github
//   node vault.js get github
//   node vault.js list
//   node vault.js rm github
//   node vault.js passwd          改主密码
//   加 --file <路径> 可指定库文件，默认 ./vault.json

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const C = {
  reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m',
  red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m',
  cyan: '\x1b[36m', gray: '\x1b[90m'
};
const COLOR = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const paint = (code, text) => (COLOR ? code + text + C.reset : text);

const KDF = { name: 'scrypt', N: 1 << 16, r: 8, p: 1 };
const MAXMEM = 256 * 1024 * 1024;

function hiddenPrompt(question) {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) {
      resolve('');
      return;
    }
    process.stdout.write(question);
    const stdin = process.stdin;
    const wasRaw = stdin.isRaw;
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let value = '';
    const cleanup = () => {
      stdin.removeListener('data', onData);
      stdin.setRawMode(Boolean(wasRaw));
      stdin.pause();
    };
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
    stdin.on('data', onData);
  });
}

async function ask(question) {
  if (!process.stdin.isTTY) return '';
  process.stdout.write(question);
  return new Promise((resolve) => {
    const stdin = process.stdin;
    stdin.resume();
    stdin.setEncoding('utf8');
    const onData = (chunk) => {
      stdin.removeListener('data', onData);
      stdin.pause();
      resolve(String(chunk).split(/\r?\n/)[0]);
    };
    stdin.on('data', onData);
  });
}

function deriveKey(password, salt) {
  return crypto.scryptSync(password, salt, 32, { N: KDF.N, r: KDF.r, p: KDF.p, maxmem: MAXMEM });
}

function seal(entries, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = deriveKey(password, salt);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from('safe-plugin-vault-v1'));
  const plaintext = Buffer.from(JSON.stringify(entries), 'utf8');
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return {
    version: 1,
    kdf: { name: KDF.name, N: KDF.N, r: KDF.r, p: KDF.p, salt: salt.toString('base64') },
    cipher: { alg: 'aes-256-gcm', iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), ct: ct.toString('base64') },
    updatedAt: new Date().toISOString()
  };
}

function open(file, password) {
  const salt = Buffer.from(file.kdf.salt, 'base64');
  const key = deriveKey(password, salt);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(file.cipher.iv, 'base64'));
  decipher.setAAD(Buffer.from('safe-plugin-vault-v1'));
  decipher.setAuthTag(Buffer.from(file.cipher.tag, 'base64'));
  try {
    const pt = Buffer.concat([decipher.update(Buffer.from(file.cipher.ct, 'base64')), decipher.final()]);
    return JSON.parse(pt.toString('utf8'));
  } catch {
    throw new Error('主密码错误，或库文件被改动过');
  }
}

function save(filePath, data) {
  const tmp = filePath + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, filePath);
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // Windows 上忽略
  }
}

function load(filePath) {
  if (!fs.existsSync(filePath)) {
    console.error(paint(C.red, `库文件不存在: ${filePath}（先执行 init）`));
    process.exit(2);
  }
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

async function masterPassword(label) {
  if (process.env.SAFE_VAULT_PASSWORD) return process.env.SAFE_VAULT_PASSWORD;
  const pw = await hiddenPrompt(label || '主密码  ');
  if (!pw) {
    console.error(paint(C.red, '主密码不能为空。'));
    process.exit(2);
  }
  return pw;
}

async function main() {
  const argv = process.argv.slice(2);
  const fileIdx = argv.indexOf('--file');
  const filePath = path.resolve(fileIdx >= 0 ? argv[fileIdx + 1] : process.env.SAFE_VAULT || './vault.json');
  const flag = (name) => {
    const i = argv.indexOf(name);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const positional = argv.filter((a, i) => !a.startsWith('--') && argv[i - 1] !== '--file' && argv[i - 1] !== '--user' && argv[i - 1] !== '--secret' && argv[i - 1] !== '--note');
  const [command, name] = positional;

  if (!command || command === 'help') {
    console.log(paint(C.bold, '本地密码库'));
    console.log('');
    console.log('  init            创建库（设置主密码）');
    console.log('  add <名称>      新增或更新一条');
    console.log('  get <名称>      查看一条');
    console.log('  list            列出所有名称（不含密码）');
    console.log('  rm <名称>       删除一条');
    console.log('  passwd          修改主密码');
    console.log('');
    console.log(paint(C.gray, `库文件 ${filePath}`));
    return;
  }

  if (command === 'init') {
    if (fs.existsSync(filePath)) {
      console.error(paint(C.red, `已存在库文件: ${filePath}`));
      process.exit(2);
    }
    const pw = await masterPassword('设置主密码  ');
    if (!process.env.SAFE_VAULT_PASSWORD) {
      const again = await hiddenPrompt('再输一次      ');
      if (pw !== again) {
        console.error(paint(C.red, '两次输入不一致。'));
        process.exit(2);
      }
    }
    save(filePath, seal({ entries: [] }, pw));
    console.log(paint(C.green, `库已创建: ${filePath}`));
    console.log(paint(C.dim, '主密码不存储在任何地方。忘了就真的打不开，请自己留个退路。'));
    return;
  }

  if (command === 'add') {
    if (!name) {
      console.error(paint(C.red, '要给出条目名称，例如 add github'));
      process.exit(2);
    }
    const master = await masterPassword();
    const data = open(load(filePath), master);
    const entry = data.entries.find((e) => e.name === name) || { name };
    entry.username = flag('--user') || (await ask('用户名/账号  ')) || entry.username || '';
    const secret = flag('--secret') || (await hiddenPrompt('密码        '));
    if (secret) entry.secret = secret;
    const note = flag('--note') || (await ask('备注（回车跳过）  '));
    if (note) entry.note = note;
    entry.updatedAt = new Date().toISOString();
    const i = data.entries.findIndex((e) => e.name === name);
    if (i >= 0) data.entries[i] = entry;
    else data.entries.push(entry);
    save(filePath, seal(data, master));
    console.log(paint(C.green, `已保存 ${name}`));
    return;
  }

  if (command === 'get') {
    const master = await masterPassword();
    const data = open(load(filePath), master);
    const entry = data.entries.find((e) => e.name === name);
    if (!entry) {
      console.error(paint(C.red, `没有 ${name} 这一条`));
      process.exit(1);
    }
    console.log('');
    console.log(paint(C.bold, entry.name));
    console.log(`账号   ${entry.username || '-'}`);
    console.log(`密码   ${paint(C.cyan, entry.secret || '-')}`);
    if (entry.note) console.log(`备注   ${entry.note}`);
    console.log(paint(C.gray, `更新   ${entry.updatedAt}`));
    console.log('');
    return;
  }

  if (command === 'list') {
    const master = await masterPassword();
    const data = open(load(filePath), master);
    if (!data.entries.length) {
      console.log(paint(C.gray, '库是空的。'));
      return;
    }
    console.log('');
    for (const e of data.entries.sort((a, b) => a.name.localeCompare(b.name))) {
      const len = (e.secret || '').length;
      console.log(`${e.name.padEnd(18)} ${(e.username || '-').padEnd(26)} ${String(len).padStart(3)} 位  ${paint(C.gray, e.updatedAt || '')}`);
    }
    console.log('');
    console.log(paint(C.gray, `共 ${data.entries.length} 条 · ${filePath}`));
    return;
  }

  if (command === 'rm') {
    const master = await masterPassword();
    const data = open(load(filePath), master);
    const before = data.entries.length;
    data.entries = data.entries.filter((e) => e.name !== name);
    if (data.entries.length === before) {
      console.error(paint(C.red, `没有 ${name} 这一条`));
      process.exit(1);
    }
    save(filePath, seal(data, master));
    console.log(paint(C.green, `已删除 ${name}`));
    return;
  }

  if (command === 'passwd') {
    const oldPw = await masterPassword('当前主密码  ');
    const data = open(load(filePath), oldPw);
    const newPw = await hiddenPrompt('新主密码    ');
    if (!process.env.SAFE_VAULT_PASSWORD) {
      const again = await hiddenPrompt('再输一次    ');
      if (newPw !== again) {
        console.error(paint(C.red, '两次输入不一致。'));
        process.exit(2);
      }
    }
    save(filePath, seal(data, newPw));
    console.log(paint(C.green, '主密码已更新，全部条目已用新密钥重新加密。'));
    return;
  }

  console.error(paint(C.red, `未知命令: ${command}`));
  process.exit(2);
}

main().catch((err) => {
  console.error(paint(C.red, err.message));
  process.exit(1);
});
