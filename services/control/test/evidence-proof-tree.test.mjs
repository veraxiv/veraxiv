import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  inclusionProofTree,
  receiptLeafHash,
  buildInclusionProof,
} from "../dist/evidence.js";
const hash = (bytes) => createHash("sha256").update(bytes).digest();
const text = (bytes) => `sha256:${bytes.toString("hex")}`;
const node = (a, b) => hash(Buffer.concat([Buffer.from([1]), a, b]));
function oracle(leaves, index) {
  if (leaves.length === 1) return { root: leaves[0], path: [] };
  const split = 2 ** Math.floor(Math.log2(leaves.length - 1));
  const left = oracle(leaves.slice(0, split), index < split ? index : 0);
  const right = oracle(leaves.slice(split), index >= split ? index - split : 0);
  return {
    root: node(left.root, right.root),
    path:
      index < split
        ? [...left.path, text(right.root)]
        : [text(left.root), ...right.path],
  };
}
test("all paths match independent recursive native wire ordering across uneven trees", () => {
  for (const size of [1, 2, 3, 4, 5, 7, 8, 9, 17, 31, 32, 33]) {
    const leaves = Array.from({ length: size }, (_, n) =>
      hash(Buffer.from(`leaf-${n}`)),
    );
    const tree = inclusionProofTree(leaves.map(text), "log-a");
    for (let index = 0; index < size; index++) {
      const expected = oracle(leaves, index),
        actual = tree.proof(index);
      assert.equal(actual.root_hash, text(expected.root));
      assert.deepEqual(actual.siblings, expected.path);
    }
  }
});
test("receipt leaves bind exact bytes and use the leaf domain", () => {
  const bytes = Buffer.from('{"payload":1}');
  assert.equal(
    receiptLeafHash(bytes),
    text(hash(Buffer.concat([Buffer.from([0]), bytes]))),
  );
  assert.notEqual(
    receiptLeafHash(bytes),
    receiptLeafHash(Buffer.from('{ "payload":1}')),
  );
  assert.notEqual(receiptLeafHash(bytes), text(hash(bytes)));
});
test("tree construction snapshots inputs and does not share mutable paths", () => {
  const hashes = [
    receiptLeafHash(Buffer.from("a")),
    receiptLeafHash(Buffer.from("b")),
  ];
  const tree = inclusionProofTree(hashes, "log-a"),
    before = tree.proof(0);
  hashes[1] = receiptLeafHash(Buffer.from("changed"));
  assert.deepEqual(tree.proof(0), before);
  assert.throws(() => before.siblings.push("bad"), TypeError);
  assert.throws(() => {
    before.root_hash = "bad";
  }, TypeError);
});
test("malformed hashes, indexes and unbounded logs are refused", () => {
  const leaf = receiptLeafHash(Buffer.from("a"));
  for (const hashes of [
    [],
    ["bad"],
    [leaf.toUpperCase()],
    Array(100001).fill(leaf),
  ])
    assert.throws(() => inclusionProofTree(hashes, "log-a"));
  assert.throws(() => inclusionProofTree([leaf], "../log"));
  const tree = inclusionProofTree([leaf], "log-a");
  for (const index of [-1, 1, 0.5, NaN, Infinity, "0"])
    assert.throws(() => tree.proof(index));
});
test("100000 leaf tree supports bounded paths beyond the former envelope limit", () => {
  const hashes = Array.from({ length: 100000 }, (_, n) =>
    receiptLeafHash(Buffer.from(`receipt-${n}`)),
  );
  const tree = inclusionProofTree(hashes, "log-large");
  for (const index of [0, 9999, 10000, 65536, 99999]) {
    const proof = tree.proof(index);
    assert.equal(proof.tree_size, 100000);
    assert(proof.siblings.length <= 17);
  }
  assert.throws(() =>
    buildInclusionProof(Array(10001).fill(Buffer.from("x")), 0, "log-large"),
  );
});
test("a changed unselected leaf changes the root while exact receipt paths agree with the legacy API", () => {
  const envelopes = [Buffer.from("a"), Buffer.from("b"), Buffer.from("c")];
  const hashes = envelopes.map(receiptLeafHash),
    tree = inclusionProofTree(hashes, "log-a");
  assert.deepEqual(tree.proof(2), buildInclusionProof(envelopes, 2, "log-a"));
  hashes[0] = receiptLeafHash(Buffer.from("altered"));
  assert.notEqual(
    tree.proof(2).root_hash,
    inclusionProofTree(hashes, "log-a").proof(2).root_hash,
  );
});
