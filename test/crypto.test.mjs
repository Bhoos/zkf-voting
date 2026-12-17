import { test } from 'node:test';
import assert from 'node:assert/strict';
import { G, encrypt, addCiphertexts, mul, eq, ptFromJson, smallDiscreteLog } from '../src/crypto.mjs';
import { runDKG, partialDecrypt, verifyPartial, combine } from '../src/trustees.mjs';
import { PoseidonTree, boardRoot, boardInclusionProof, verifyBoardInclusion } from '../src/merkle.mjs';

test('threshold ElGamal: any t of n decrypt the homomorphic sum', () => {
  const { trustees, transcript } = runDKG(5, 3);
  const pk = ptFromJson(transcript.publicKey);
  const votes = [1, 0, 1, 1, 0, 1];
  const sum = votes.map((v) => encrypt(pk, v, 12345n + BigInt(v))).reduce(addCiphertexts);
  for (const subset of [[0, 1, 2], [2, 3, 4], [0, 2, 4, 1]]) {
    const partials = subset.map((i) => partialDecrypt(trustees[i], sum.c1));
    assert.ok(partials.every((p) => verifyPartial(transcript, sum.c1, p)));
    assert.equal(smallDiscreteLog(combine(sum.c2, partials), votes.length), 4);
  }
});

test('fewer than t trustees do not recover the plaintext', () => {
  const { trustees, transcript } = runDKG(5, 3);
  const ct = encrypt(ptFromJson(transcript.publicKey), 1, 999n);
  const M = combine(ct.c2, [0, 1].map((i) => partialDecrypt(trustees[i], ct.c1)));
  assert.ok(!eq(M, G));
});

test('Chaum–Pedersen rejects a wrong partial decryption', () => {
  const { trustees, transcript } = runDKG(3, 2);
  const A = mul(G, 777n);
  const p = partialDecrypt(trustees[0], A);
  const forged = { ...p, D: mul(ptFromJson(p.D), 2n).map(String) };
  assert.ok(verifyPartial(transcript, A, p));
  assert.ok(!verifyPartial(transcript, A, forged));
  assert.ok(!verifyPartial(transcript, A, { ...p, trustee: 2 }));
});

test('Poseidon tree paths and board inclusion proofs', () => {
  const t = new PoseidonTree(4, [1n, 2n, 3n]);
  assert.equal(t.path(2).pathIndices.length, 4);
  const leaves = ['a', 'b', 'c', 'd', 'e'];
  const root = boardRoot(leaves);
  leaves.forEach((l, i) => assert.ok(verifyBoardInclusion(l, i, boardInclusionProof(leaves, i), root)));
  assert.ok(!verifyBoardInclusion('x', 1, boardInclusionProof(leaves, 1), root));
});
