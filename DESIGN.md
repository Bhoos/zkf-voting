# ZK Booth Voting: Design

An in-person voting system where:

- **anyone** can verify the tally from public data;
- **only the voter** can confirm their ballot was recorded, and they can check that the booth device encrypts honestly;
- **nobody**, the voter included, can prove to anyone else how a ballot was cast.

The private booth provides what cryptography alone can't: nobody watches you vote, and you leave with nothing that reveals your choice. Zero-knowledge proofs and threshold encryption make everything after the booth publicly checkable.

The prototype in this repository implements this design at laptop scale. Sections marked *(production)* describe what a real deployment adds.

## 1. Goals

| Property | Meaning | Mechanism |
|---|---|---|
| Universal verifiability | Anyone can check the tally equals the sum of valid, eligible, non-duplicate ballots | Public board, per-ballot SNARKs, homomorphic sum, decryption proofs |
| Cast as intended | The booth device encrypted what the voter selected | Cast-or-spoil (Benaloh) challenge, checked at an independent kiosk or at home |
| Recorded as cast | The voter's ballot is on the board | Tracking code + Merkle inclusion proof |
| Ballot privacy | Nobody learns how anyone voted | Threshold ElGamal; only the aggregate is ever decrypted |
| Receipt-freeness | The voter can't prove their vote to anyone | Private booth, randomness destroyed, tracking code reveals nothing |
| One person, one vote | Each checked-in voter casts at most one counted ballot | Poll book + anonymous token + nullifier + reconciliation |

## 2. Actors

- **Election authority**: prints sealed ballot tokens and publishes their commitments.
- **Poll workers**: check ID, mark the poll book, and hand each voter a random sealed token. They know *who* voted, never *which* token they got.
- **Booth device**: encrypts the vote, builds the ZK proof, prints a tracking code, and offers cast or spoil.
- **Audit kiosk**: an independent device (different vendor and software) that checks spoiled ballots.
- **Trustees (n)**: jointly hold the election key; any **t** decrypt the final totals.
- **Bulletin board**: a public append-only record of cast ballots, spoiled ballots and per-precinct check-in counts.
- **Auditor**: anyone. Runs `npm run verify`.

## 3. Cryptographic building blocks

| Block | Choice | Notes |
|---|---|---|
| Encryption curve | BabyJubJub (base `Base8`, subgroup order `l`) | Native to BN254, so cheap inside circuits |
| Hash | Poseidon (in-circuit), SHA-256 (board, codes, Fiat–Shamir) | |
| Encryption | Exponential ElGamal: `C1 = r·G`, `C2 = v·G + r·PK` | Additively homomorphic |
| Key generation | Feldman-VSS distributed key generation | Each trustee's verification key is publicly derivable |
| Decryption proof | Chaum–Pedersen (Fiat–Shamir) | Proves `log_G(PK_j) = log_C1(D_j)` |
| Ballot proof | Groth16 over BN254 (circom + snarkjs) | *(production)* multi-party setup ceremony, or PLONK/Halo2 |

## 4. Protocol

### 4.1 Before election day
1. Trustees run the DKG and publish their Feldman commitments. `PK = Σ A_i0`.
2. The authority prints sealed ballot tokens, each holding a credential `(secret, trapdoor)`, at least as many as eligible voters. It publishes every `commitment = Poseidon(secret, trapdoor)` and builds the token tree, whose root goes into the election record.
3. Tokens are shipped to precincts sealed, like blank paper ballots, and the count is logged per precinct.

### 4.2 Check-in
The poll worker checks ID against the poll book, marks the voter as checked in, and hands over a token drawn at random from the stack. The poll book records names, the token is anonymous, and nothing records which token went to whom.

### 4.3 In the booth
1. The voter scans the token and makes a selection.
2. The device encodes the vote one-hot, encrypts each entry with fresh randomness, computes `nullifier = Poseidon(secret, electionId)`, and builds a Groth16 proof that:
   - the token's commitment is a leaf under the published root,
   - the nullifier is derived from the same secret,
   - the vote is exactly one candidate,
   - each ciphertext correctly encrypts its entry under `PK`.
3. The device prints a **tracking code**, `H(C1, C2)` shortened to 16 hex digits. This commits the device to the ciphertext *before* it knows what the voter will do next.
4. The voter chooses:
   - **Spoil**: the device reveals the vote and randomness on paper. The voter checks it at the **audit kiosk** (or later at home): the opening must reproduce the ciphertexts *and* show the candidate they selected. The spoiled ballot never counts, and the voter starts over with the same token.
   - **Cast**: the precinct **consumes the token immediately** (a reused nullifier is refused on the spot), the ballot goes into the precinct's box, and the device destroys the randomness.

Because the device can't predict which ballots will be spoiled, a device that changes votes is caught with probability that grows quickly with the number of voters who spoil.

### 4.4 Polls close
The precinct **shuffles** its cast and spoiled ballots and posts them to the board, along with its check-in count. Posting only at close, in random order, means board position and timing can't be matched against the order people left the booths.

Spoiled ballots are published *without* nullifier or proof, so they can't be linked to the ballot the same voter later cast.

The board rejects any ballot with an invalid proof or a nullifier already seen, and publishes a digest over cast ballots, spoiled ballots and precinct counts. *(production: signed by independent observers.)*

### 4.5 At home
The voter looks up each tracking code:
- **Cast code**: the board serves a Merkle inclusion proof against its published root. The code depends only on ciphertexts, so it says nothing about the vote.
- **Spoiled code**: the board shows the decrypted choice, so the voter can confirm it was what they selected.

### 4.6 Tally
1. Anyone sums all cast ballots per candidate: `A_i = Σ C1_i`, `B_i = Σ C2_i`.
2. Any t trustees publish `D_{j,i} = s_j · A_i` with Chaum–Pedersen proofs.
3. Anyone combines them: `M_i = B_i − Σ λ_j D_{j,i} = count_i · G`, and recovers `count_i` by search.

### 4.7 Universal verification
From public data only, the auditor checks:
1. The election key matches the trustees' commitments.
2. The token tree root matches the published commitments.
3. The board root and digest match its contents.
4. **Cast ballots ≤ check-ins**, per the precinct records.
5. Every spoiled opening reproduces its ciphertexts and is a valid single vote.
6. Every cast ballot is well-formed and its ZK proof verifies.
7. No nullifier appears twice.
8. The aggregate ciphertexts equal the sum of cast ballots.
9. Each partial decryption proof verifies, with at least t distinct trustees.
10. The published counts are exactly the decrypted totals and sum to the number of ballots.

## 5. Why the voter can't prove their vote

| What the voter leaves with | What it proves to a third party |
|---|---|
| Cast tracking code | Only that *some* ballot was cast; the ciphertext hides the vote |
| Spoiled ballot paper | A choice that, by definition, was **not** counted |
| Their token card (if kept) | Which ciphertext was theirs (via nullifier), but still not its content |

The randomness that would open a cast ballot is destroyed inside the booth. Phones and cameras are kept out of the booth, as with any polling place.

## 6. Threat model

| Adversary | Can | Detected or prevented by |
|---|---|---|
| Cheating booth device | Encrypt a different vote | Spoiled ballots checked at an independent kiosk or at home |
| Booth device dropping ballots | Not post a cast ballot | Voter's at-home lookup fails; precinct counts don't add up |
| Insider replaying a voter's token | Cast a second ballot with it | Token consumed at cast; the second use is refused in the booth |
| Insider using a token before its voter | Pre-empt the voter's ballot | The voter is refused in the booth, which raises an alarm; the issue is logged |
| Insider using unissued tokens (ballot stuffing) | Add valid-looking ballots | **Cast ballots > check-ins** fails verification |
| Authority that printed the tokens | Knows every token secret, so the same as the two rows above | Reconciliation; *(production)* tokens generated by several parties, or the token secret completed with randomness made in the booth |
| < t trustees | — | Can't decrypt anything |
| ≥ t trustees colluding | Decrypt individual ballots (privacy loss) | Can't change the tally: proofs fail |
| Board operator | Censor or reorder | Voter lookups; observers' signatures on the digest |
| Coercer or vote buyer | Ask for proof of the vote | Nothing the voter leaves with proves it (section 5) |

## 7. From prototype to production

| Area | Prototype | Production |
|---|---|---|
| Scale | 1 precinct, tree depth 10 (1,024 tokens), 3 candidates | Depth 24+, many precincts, recursive SNARK aggregation so auditors check one proof |
| Trusted setup | Local single-party Groth16 setup | Multi-party ceremony, or a universal or transparent proof system |
| DKG | Feldman VSS, honest-but-checked | Pedersen DKG with complaint rounds and proofs of knowledge |
| Tokens | Generated by one authority | Generated jointly, or secret completed inside the booth |
| Paper trail | — | Device also prints a human-readable paper ballot for a risk-limiting audit |
| Board | In-memory with SHA-256 root and digest | Replicated transparency log; digest signed by independent observers |
| Audit kiosk | Same codebase | Independent implementation from a different vendor |
| Spoil rate | Voluntary | Poll workers encourage it; some precincts audit randomly selected booths during the day |
