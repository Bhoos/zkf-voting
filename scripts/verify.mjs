// Universal verification CLI: `npm run verify [dir]` (default: out/).
// Reads only the published records; needs no secrets.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { verifyElection } from '../src/verify.mjs';

const dir = process.argv[2] ?? 'out';
const load = (f) => JSON.parse(readFileSync(join(dir, f), 'utf8'));
const { ok } = await verifyElection(load('election.json'), load('board.json'), load('tally.json'), console.log);
console.log(ok ? '\nElection VERIFIED' : '\nElection verification FAILED');
process.exit(ok ? 0 : 1);
