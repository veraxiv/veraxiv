#!/usr/bin/env node
import { createHash, sign, verify, createPrivateKey, createPublicKey } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, open, readFile, realpath, writeFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const FORMAT = 'veraxiv-release-manifest/v1';
const REVISION = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;

function canonical(value) {
  return Buffer.from(`${JSON.stringify(value)}\n`, 'utf8');
}

function assertRelativeArtifact(name) {
  if (typeof name !== 'string' || !name || name.includes('\\') || name.startsWith('/')
    || name.split('/').some((part) => !/^[A-Za-z0-9._-]+$/.test(part) || part === '.' || part === '..')) {
    throw new Error('INVALID_ARTIFACT_PATH');
  }
}

async function readArtifact(root, name) {
  assertRelativeArtifact(name);
  const file = path.resolve(root, ...name.split('/'));
  const relative = path.relative(root, file);
  if (!relative || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) throw new Error('INVALID_ARTIFACT_PATH');
  const actual = await realpath(file);
  const realRoot = await realpath(root);
  const actualRelative = path.relative(realRoot, actual);
  if (!actualRelative || actualRelative.startsWith(`..${path.sep}`) || path.isAbsolute(actualRelative)) throw new Error('INVALID_ARTIFACT_PATH');
  const info = await lstat(file);
  if (!info.isFile() || info.isSymbolicLink()) throw new Error('ARTIFACT_NOT_REGULAR_FILE');
  const handle = await open(actual, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  try {
    const opened = await handle.stat();
    if (!opened.isFile()) throw new Error('ARTIFACT_NOT_REGULAR_FILE');
    return await handle.readFile();
  } finally {
    await handle.close();
  }
}

export async function createManifest({ root, version, sourceRevision, files }) {
  const absoluteRoot = path.resolve(root);
  if (!/^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$/.test(version ?? '') || !REVISION.test(sourceRevision ?? '')
    || !Array.isArray(files) || files.length === 0 || files.length > 4096) throw new Error('INVALID_RELEASE_INPUT');
  const names = [...files];
  if (new Set(names).size !== names.length) throw new Error('DUPLICATE_ARTIFACT_PATH');
  names.sort((left, right) => left < right ? -1 : left > right ? 1 : 0);
  const artifacts = [];
  for (const name of names) {
    const bytes = await readArtifact(absoluteRoot, name);
    artifacts.push({ path: name, bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') });
  }
  return { format: FORMAT, product: 'veraxiv', version, sourceRevision, artifacts };
}

export function signManifest(manifest, privateKeyPem) {
  const key = createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('RELEASE_KEY_MUST_BE_ED25519');
  return sign(null, canonical(manifest), key);
}

export function verifyManifest(manifest, signature, publicKeyPem) {
  if (!manifest || Object.keys(manifest).sort().join(',') !== 'artifacts,format,product,sourceRevision,version'
    || manifest.format !== FORMAT || manifest.product !== 'veraxiv' || !REVISION.test(manifest.sourceRevision ?? '')
    || !/^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$/.test(manifest.version ?? '')
    || !Array.isArray(manifest.artifacts) || manifest.artifacts.length === 0) throw new Error('RELEASE_MANIFEST_INVALID');
  const paths = new Set();
  let previous = '';
  for (const artifact of manifest.artifacts) {
    if (!artifact || Object.keys(artifact).sort().join(',') !== 'bytes,path,sha256' || typeof artifact.path !== 'string' || paths.has(artifact.path)
      || artifact.path < previous || !Number.isSafeInteger(artifact.bytes) || artifact.bytes < 0
      || !/^[a-f0-9]{64}$/.test(artifact.sha256 ?? '')) throw new Error('RELEASE_MANIFEST_INVALID');
    assertRelativeArtifact(artifact.path);
    paths.add(artifact.path);
    previous = artifact.path;
  }
  const key = createPublicKey(publicKeyPem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('RELEASE_KEY_MUST_BE_ED25519');
  if (!verify(null, canonical(manifest), key, signature)) throw new Error('RELEASE_SIGNATURE_INVALID');
}

function assertCleanRevision(root, revision) {
  let head;
  let status;
  try {
    head = execFileSync('git', ['rev-parse', '--verify', 'HEAD'], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    status = execFileSync('git', ['status', '--porcelain=v1', '--untracked-files=all'], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  } catch {
    throw new Error('RELEASE_SOURCE_NOT_GIT');
  }
  if (head !== revision || status.length !== 0) throw new Error('RELEASE_SOURCE_NOT_CLEAN_AT_REVISION');
}

export async function verifyArtifacts({ root, manifest }) {
  const absoluteRoot = path.resolve(root);
  const seen = new Set();
  let previous = '';
  for (const artifact of manifest.artifacts) {
    if (!artifact || typeof artifact.path !== 'string' || seen.has(artifact.path) || artifact.path < previous) throw new Error('RELEASE_MANIFEST_INVALID');
    seen.add(artifact.path);
    previous = artifact.path;
    const bytes = await readArtifact(absoluteRoot, artifact.path);
    const digest = createHash('sha256').update(bytes).digest('hex');
    if (bytes.length !== artifact.bytes || digest !== artifact.sha256) throw new Error('RELEASE_ARTIFACT_MISMATCH');
  }
}

function argumentsOf(argv) {
  const result = { command: argv[0], files: [] };
  for (let index = 1; index < argv.length; index++) {
    const item = argv[index];
    if (item === '--files') {
      while (argv[index + 1] && !argv[index + 1].startsWith('--')) result.files.push(argv[++index]);
      continue;
    }
    if (!item.startsWith('--') || !argv[index + 1]) throw new Error('INVALID_ARGUMENTS');
    result[item.slice(2)] = argv[++index];
  }
  return result;
}

async function main() {
  const args = argumentsOf(process.argv.slice(2));
  if (args.command === 'create') {
    const root = path.resolve(args.root ?? '');
    assertCleanRevision(root, args.revision);
    const manifest = await createManifest({ root, version: args.version, sourceRevision: args.revision, files: args.files });
    const signature = signManifest(manifest, await readFile(args['private-key']));
    const output = path.resolve(args.output ?? '');
    await writeFile(`${output}.json`, canonical(manifest), { flag: 'wx', mode: 0o600 });
    await writeFile(`${output}.sig`, `${signature.toString('base64')}\n`, { flag: 'wx', mode: 0o600 });
    process.stdout.write(`manifest_sha256=${createHash('sha256').update(canonical(manifest)).digest('hex')} artifacts=${manifest.artifacts.length}\n`);
    return;
  }
  if (args.command === 'verify') {
    const manifestBytes = await readFile(args.manifest);
    const manifest = JSON.parse(manifestBytes.toString('utf8'));
    const signature = Buffer.from((await readFile(args.signature, 'utf8')).trim(), 'base64');
    verifyManifest(manifest, signature, await readFile(args['public-key']));
    await verifyArtifacts({ root: args.root, manifest });
    process.stdout.write(`signature=valid artifacts=${manifest.artifacts.length}\n`);
    return;
  }
  throw new Error('USAGE: manifest.mjs create|verify ...');
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((error) => {
    process.stderr.write(`release-manifest: ${error instanceof Error ? error.message : 'FAILED'}\n`);
    process.exitCode = 2;
  });
}
