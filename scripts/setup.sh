#!/usr/bin/env bash
# Compiles the ballot circuit and runs a LOCAL, single-party Groth16 setup.
# This is for development only: production needs a multi-party ceremony
# (or a proof system with a universal/transparent setup).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
SNARKJS="npx snarkjs"

echo "==> Compiling circuit"
npx circom2 circuits/ballot.circom --r1cs --wasm -o build

if [ ! -f build/pot15_final.ptau ]; then
  echo "==> Powers of tau (phase 1, 2^15)"
  $SNARKJS powersoftau new bn128 15 build/pot15_0.ptau
  $SNARKJS powersoftau contribute build/pot15_0.ptau build/pot15_1.ptau \
    --name="dev" -e="$(head -c 32 /dev/urandom | xxd -p -c 64)"
  $SNARKJS powersoftau prepare phase2 build/pot15_1.ptau build/pot15_final.ptau
  rm -f build/pot15_0.ptau build/pot15_1.ptau
fi

echo "==> Circuit-specific setup (phase 2)"
$SNARKJS groth16 setup build/ballot.r1cs build/pot15_final.ptau build/ballot_0.zkey
$SNARKJS zkey contribute build/ballot_0.zkey build/ballot.zkey \
  --name="dev" -e="$(head -c 32 /dev/urandom | xxd -p -c 64)"
$SNARKJS zkey export verificationkey build/ballot.zkey build/verification_key.json
rm -f build/ballot_0.zkey
echo "==> Done: build/ballot.zkey, build/verification_key.json"
