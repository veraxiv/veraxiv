// Local product packaging only. Does not run tests, gate slices, publish or deploy.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { cp, lstat, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const profiles = {
  go: {
    name: "veraxiv-go-0.1.0",
    output: "packages/sdk-go/dist",
    files: ["packages/sdk-go/go.mod", "packages/sdk-go/LICENSE", "packages/sdk-go/README.md"],
    trees: ["packages/sdk-go/contracts", "packages/sdk-go/internal", "packages/sdk-go/testdata"],
    flat: "packages/sdk-go",
    strip: "packages/sdk-go/",
  },
  rust: {
    name: "veraxiv-rust-0.1.0",
    output: "packages/sdk-rust/dist",
    files: ["LICENSE", "packages/sdk-rust/Cargo.toml", "packages/sdk-rust/Cargo.lock", "packages/sdk-rust/README.md", "packages/contracts/generated/rust/Cargo.toml", "enforcement/crypto/Cargo.toml", "enforcement/crypto/Cargo.lock"],
    trees: ["packages/sdk-rust/src", "packages/sdk-rust/tests", "packages/contracts/generated/rust/src", "packages/contracts/json-schema/v1", "packages/contracts/fixtures/signatures", "enforcement/crypto/src"],
    strip: "",
  },
};

async function regularFiles(relative) {
  const info = await lstat(join(root, relative));
  if (info.isSymbolicLink()) throw new Error(`Packaging refuses symlink: ${relative}`);
  if (info.isFile()) return [relative];
  if (!info.isDirectory()) throw new Error(`Packaging refuses special file: ${relative}`);
  const entries = await readdir(join(root, relative));
  const files = [];
  for (const entry of entries.sort()) files.push(...await regularFiles(`${relative}/${entry}`));
  return files;
}

async function packageSdk(language) {
  const profile = profiles[language];
  const files = [...profile.files];
  for (const tree of profile.trees) files.push(...await regularFiles(tree));
  if (profile.flat) {
    for (const file of (await readdir(join(root, profile.flat))).sort()) {
      if (file.endsWith(".go")) files.push(`${profile.flat}/${file}`);
    }
  }
  const stage = await mkdtemp(join(tmpdir(), "veraxiv-sdk-package-"));
  try {
    const bundle = join(stage, profile.name);
    await mkdir(bundle);
    const inventory = [];
    for (const source of [...new Set(files)].sort()) {
      const info = await lstat(join(root, source));
      if (!info.isFile() || info.isSymbolicLink()) throw new Error(`Not a regular source: ${source}`);
      const relative = source.slice(profile.strip.length);
      const target = join(bundle, relative);
      await mkdir(dirname(target), { recursive: true });
      const bytes = await readFile(join(root, source));
      await writeFile(target, bytes);
      inventory.push({ path: relative, source, bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") });
    }
    if (language === "rust") {
      await cp(join(bundle, "packages/sdk-rust/README.md"), join(bundle, "README.md"));
      inventory.push({ ...inventory.find((item) => item.path === "packages/sdk-rust/README.md"), path: "README.md" });
    }
    await writeFile(join(bundle, "SOURCE-INVENTORY.json"), JSON.stringify({ version: "0.1.0", status: "UNPUBLISHED_DEVELOPMENT", language, files: inventory }, null, 2) + "\n");
    const output = join(root, profile.output);
    await mkdir(output, { recursive: true });
    const archive = join(output, `${profile.name}.tar.gz`);
    execFileSync("tar", ["-czf", archive, "-C", stage, profile.name], { env: { ...process.env, COPYFILE_DISABLE: "1" } });
    const digest = createHash("sha256").update(await readFile(archive)).digest("hex");
    await writeFile(`${archive}.sha256`, `${digest}  ${profile.name}.tar.gz\n`);
    console.log(`${language}: ${profile.output}/${profile.name}.tar.gz (${inventory.length} source files)`);
  } finally {
    // Only this invocation's freshly created packaging directory is removed.
    await rm(stage, { recursive: true });
  }
}

const requested = process.argv.slice(2);
const languages = requested.length ? requested : Object.keys(profiles);
if (languages.some((language) => !Object.hasOwn(profiles, language))) throw new Error("Supported SDK profiles: go rust");
for (const language of [...new Set(languages)]) await packageSdk(language);
