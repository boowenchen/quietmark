#!/usr/bin/env node
// Compiles a Noir package with noir_wasm 1.0.0 (the compiler of nargo 1.0.0) on any OS and
// writes target/<name>.json like `nargo compile`. nargo has no Windows build.
//
// The one dependency (noir-lang/sha256 v0.3.0) is fetched here from the tagged GitHub
// archive and checked against a pinned SHA-256, then placed where noir_wasm looks for it
// (its own GitHub resolver mis-handles paths on Windows).
// Usage: node circuits/receipt/tools/compile.mjs <package-dir>
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path, { join, resolve } from 'node:path';
import { compile_program, createFileManager } from '@noir-lang/noir_wasm';

const DEPS = [
  {
    dir: join('libs', 'noir-lang', 'sha256@v0.3.0'),
    url: 'https://codeload.github.com/noir-lang/sha256/tar.gz/refs/tags/v0.3.0',
    sha256: 'ae6e30dc12bc909f616024ab6ce36609b5e7de119236430caaaad9212162bbe8',
  },
];

async function ensureDep(pkgDir, dep) {
  const dest = join(pkgDir, dep.dir);
  if (existsSync(join(dest, 'Nargo.toml'))) return;
  const res = await fetch(dep.url);
  if (!res.ok) throw new Error(`fetch ${dep.url}: ${res.status}`);
  const buf = Buffer.from(await res.arrayBuffer());
  const got = createHash('sha256').update(buf).digest('hex');
  if (got !== dep.sha256) throw new Error(`${dep.url}: sha256 ${got} != pinned ${dep.sha256}`);
  const tgz = join(tmpdir(), `qm-dep-${dep.sha256}.tgz`);
  writeFileSync(tgz, buf);
  rmSync(dest, { recursive: true, force: true });
  mkdirSync(dest, { recursive: true });
  const tar = process.platform === 'win32' ? join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'tar.exe') : 'tar';
  execFileSync(tar, ['-xzf', tgz, '--strip-components=1', '-C', dest]);
  rmSync(tgz);
}

const dir = resolve(process.argv[2] ?? '.');
const name = /name\s*=\s*"([^"]+)"/.exec(readFileSync(join(dir, 'Nargo.toml'), 'utf8'))[1];
for (const dep of DEPS) await ensureDep(dir, dep);

// noir_wasm hands file paths to the compiler (wasm32), which only understands '/'. On
// Windows, give it a drive-relative POSIX path and make the path module POSIX for it.
const nativeJoin = path.join; // kept before the switch below
let projectPath = dir;
if (process.platform === 'win32') {
  const drive = dir.slice(0, 2);
  if (process.cwd().slice(0, 2).toLowerCase() !== drive.toLowerCase()) process.chdir(`${drive}\\`);
  projectPath = dir.slice(2).replaceAll('\\', '/');
  for (const k of ['join', 'resolve', 'dirname', 'basename', 'relative', 'isAbsolute', 'normalize', 'parse', 'format', 'extname', 'sep', 'delimiter']) {
    path[k] = path.posix[k];
  }
}
const t0 = Date.now();
const fm = createFileManager(projectPath);
const quiet = process.env.QM_DEBUG ? console.log : () => {};
const out = await compile_program(fm, undefined, quiet, quiet);
const program = out.program;
mkdirSync(nativeJoin(dir, 'target'), { recursive: true });
const file = nativeJoin(dir, 'target', `${name}.json`);
writeFileSync(file, JSON.stringify(program));
const hash = createHash('sha256').update(Buffer.from(program.bytecode, 'base64')).digest('hex');
console.log(`compiled ${name} in ${((Date.now() - t0) / 1000).toFixed(1)} s -> ${file}`);
console.log(`noir_version ${program.noir_version}`);
console.log(`bytecode_sha256 ${hash}`);
console.log(`peak rss ${(process.resourceUsage().maxRSS / 1024).toFixed(0)} MB`);
