// Threshold ElGamal trustees: Feldman-VSS distributed key generation,
// partial decryption with Chaum–Pedersen proofs, and Lagrange combination.
import {
  G, L, IDENTITY, add, sub, mul, eq, mod, modInv, randomScalar, challenge, ptToJson, ptFromJson,
} from './crypto.mjs';

/**
 * Runs a Feldman DKG among n trustees with threshold t (all in-process here;
 * in production each step is a message between independent parties).
 * Returns the private trustee objects and the public transcript.
 */
export function runDKG(n, t) {
  if (t < 1 || t > n) throw new Error('bad threshold');
  // Each trustee i picks a random polynomial f_i of degree t-1.
  const polys = Array.from({ length: n }, () => Array.from({ length: t }, () => randomScalar()));
  // Public Feldman commitments A_ik = a_ik · G.
  const commitments = polys.map((coeffs) => coeffs.map((a) => mul(G, a)));

  const trustees = [];
  for (let j = 1; j <= n; j++) {
    let share = 0n;
    for (let i = 0; i < n; i++) {
      const sij = evalPoly(polys[i], BigInt(j));
      // Recipient checks the dealt share against the public commitments.
      if (!eq(mul(G, sij), feldmanEval(commitments[i], BigInt(j)))) throw new Error(`bad share ${i}->${j}`);
      share = mod(share + sij, L);
    }
    trustees.push({ id: j, share });
  }

  const publicKey = commitments.reduce((acc, c) => add(acc, c[0]), IDENTITY);
  return {
    trustees,
    transcript: {
      n,
      t,
      publicKey: ptToJson(publicKey),
      commitments: commitments.map((c) => c.map(ptToJson)),
    },
  };
}

function evalPoly(coeffs, x) {
  let y = 0n;
  for (let k = coeffs.length - 1; k >= 0; k--) y = mod(y * x + coeffs[k], L);
  return y;
}

function feldmanEval(commits, x) {
  let acc = IDENTITY;
  let xk = 1n;
  for (const A of commits) {
    acc = add(acc, mul(A, xk));
    xk = mod(xk * x, L);
  }
  return acc;
}

/** Trustee j's public verification key s_j·G, derived only from public commitments. */
export function verificationKey(transcript, j) {
  return transcript.commitments
    .map((c) => feldmanEval(c.map(ptFromJson), BigInt(j)))
    .reduce((acc, p) => add(acc, p), IDENTITY);
}

/** Partial decryption D = s·A with a proof that log_G(VK) = log_A(D). */
export function partialDecrypt(trustee, A) {
  const D = mul(A, trustee.share);
  const vk = mul(G, trustee.share);
  const w = randomScalar();
  const a1 = mul(G, w);
  const a2 = mul(A, w);
  const c = challenge('chaum-pedersen', G, vk, A, D, a1, a2);
  const z = mod(w + c * trustee.share, L);
  return { trustee: trustee.id, D: ptToJson(D), proof: { a1: ptToJson(a1), a2: ptToJson(a2), z: z.toString() } };
}

export function verifyPartial(transcript, A, partial) {
  const vk = verificationKey(transcript, partial.trustee);
  const D = ptFromJson(partial.D);
  const a1 = ptFromJson(partial.proof.a1);
  const a2 = ptFromJson(partial.proof.a2);
  const z = BigInt(partial.proof.z);
  const c = challenge('chaum-pedersen', G, vk, A, D, a1, a2);
  return eq(mul(G, z), add(a1, mul(vk, c))) && eq(mul(A, z), add(a2, mul(D, c)));
}

/** Lagrange coefficient at x=0 for trustee j among the given ids. */
export function lagrange(j, ids) {
  let num = 1n;
  let den = 1n;
  for (const m of ids) {
    if (m === j) continue;
    num = mod(num * BigInt(m), L);
    den = mod(den * (BigInt(m) - BigInt(j)), L);
  }
  return mod(num * modInv(den, L), L);
}

/** Recovers count·G = B − Σ λ_j·D_j from t partial decryptions. */
export function combine(B, partials) {
  const ids = partials.map((p) => p.trustee);
  if (new Set(ids).size !== ids.length) throw new Error('duplicate trustee');
  const S = partials.reduce((acc, p) => add(acc, mul(ptFromJson(p.D), lagrange(p.trustee, ids))), IDENTITY);
  return sub(B, S);
}
