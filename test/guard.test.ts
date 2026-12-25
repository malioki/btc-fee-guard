import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as bitcoin from 'bitcoinjs-lib';
import * as ecc from 'tiny-secp256k1';
import { ECPairFactory } from 'ecpair';
import {
  assertSafePsbt, assertSafeTransaction, checkAddress, checkPsbt, checkScript, checkTransaction,
  decodeSegwit, FeeGuardError, outputValueFromRawTx,
} from '../src/index.js';

bitcoin.initEccLib(ecc);

const bytes = (n: number, fill = 7) => new Uint8Array(n).fill(fill);
// x-coordinate of the secp256k1 generator: a valid x-only public key
const G_X = Uint8Array.from(Buffer.from('79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'));
const BTC = 100_000_000;

// The December 2026 case: bc1p addresses, 42 characters, 20-byte version 1 program.
const BAD_TAPROOT = bitcoin.address.toBech32(bytes(20), 1, 'bc');
const TAPROOT = bitcoin.address.toBech32(G_X, 1, 'bc');
const P2WPKH = bitcoin.address.toBech32(bytes(20), 0, 'bc');
const P2WSH = bitcoin.address.toBech32(bytes(32), 0, 'bc');

test('addresses: decoding agrees with bitcoinjs-lib', () => {
  for (const [addr, version, len] of [[BAD_TAPROOT, 1, 20], [TAPROOT, 1, 32], [P2WPKH, 0, 20], [P2WSH, 0, 32]] as const) {
    const ours = decodeSegwit(addr)!;
    const theirs = bitcoin.address.fromBech32(addr);
    assert.equal(ours.version, theirs.version);
    assert.equal(ours.version, version);
    assert.equal(ours.program.length, len);
    assert.deepEqual([...ours.program], [...theirs.data]);
  }
  assert.equal(BAD_TAPROOT.length, 42);
  assert.equal(TAPROOT.length, 62);
});

test('addresses: ordinary types are safe', () => {
  assert.equal(checkAddress(TAPROOT).type, 'p2tr');
  assert.equal(checkAddress(P2WPKH).type, 'p2wpkh');
  assert.equal(checkAddress(P2WSH).type, 'p2wsh');
  assert.equal(checkAddress('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa').type, 'p2pkh');
  const p2sh = bitcoin.payments.p2sh({ hash: bytes(20) }).address!;
  assert.equal(checkAddress(p2sh).type, 'p2sh');
  for (const a of [TAPROOT, P2WPKH, P2WSH, p2sh]) assert.equal(checkAddress(a).safe, true, a);
});

test('addresses: the 23.2 BTC mistake is caught', () => {
  const r = checkAddress(BAD_TAPROOT);
  assert.equal(r.safe, false);
  assert.equal(r.type, 'anyone_can_spend');
  assert.match(r.reason, /20 bytes instead of 32/);
});

test('addresses: future witness versions, wrong network, bad checksum', () => {
  const v2 = bitcoin.address.toBech32(bytes(32), 2, 'bc');
  assert.equal(checkAddress(v2).type, 'anyone_can_spend');
  assert.equal(checkAddress(bitcoin.address.toBech32(bytes(20), 0, 'tb')).safe, false);
  assert.equal(checkAddress(bitcoin.address.toBech32(bytes(20), 0, 'tb'), 'testnet').safe, true);
  const broken = TAPROOT.slice(0, -1) + (TAPROOT.endsWith('q') ? 'p' : 'q');
  assert.equal(checkAddress(broken).type, 'nonstandard');
  assert.equal(checkAddress('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb').safe, false);
  // version 0 encoded with bech32m (or 1 with bech32) is invalid per BIP 350
  assert.equal(decodeSegwit(TAPROOT.replace(/^bc1p/, 'bc1q')), null);
});

test('scripts: classification', () => {
  const s = (a: string) => bitcoin.address.toOutputScript(a);
  assert.equal(checkScript(s(TAPROOT)).type, 'p2tr');
  assert.equal(checkScript(s(P2WPKH)).type, 'p2wpkh');
  assert.equal(checkScript(s('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa')).type, 'p2pkh');
  assert.equal(checkScript('51024e73').type, 'p2a');
  assert.equal(checkScript('51024e73').safe, true);
  assert.equal(checkScript(Uint8Array.from([0x51, 20, ...bytes(20)])).type, 'anyone_can_spend');
  assert.equal(checkScript(Uint8Array.from([0x00, 25, ...bytes(25)])).type, 'unspendable');
  assert.equal(checkScript('6a0461626364').type, 'op_return');
  assert.equal(checkScript('51').type, 'anyone_can_spend');
  assert.equal(checkScript('').type, 'anyone_can_spend');
});

test('transaction: the real case — five outputs to 20-byte bc1p addresses', () => {
  const r = checkTransaction({
    inputs: [{ value: 2_321_721_198 + 5_000 }],
    outputs: [2.2, 3, 9, 9, 0.01721198].map((v) => ({ address: BAD_TAPROOT, value: Math.round(v * BTC) })),
  });
  assert.equal(r.ok, false);
  assert.equal(r.issues.filter((i) => i.code === 'unsafe_output').length, 5);
  assert.throws(() => assertSafeTransaction({
    inputs: [{ value: 2 * BTC }], outputs: [{ address: BAD_TAPROOT, value: BTC }, { address: P2WPKH, value: BTC - 2_000, isChange: true }],
  }), FeeGuardError);
});

test('transaction: forgotten change', () => {
  const r = checkTransaction({ inputs: [{ value: 23.25 * BTC }], outputs: [{ address: TAPROOT, value: 0.05 * BTC }] });
  assert.equal(r.ok, false);
  assert.equal(r.fee, 23.2 * BTC);
  const codes = r.issues.map((i) => i.code);
  assert.ok(codes.includes('fee_too_high'));
  assert.ok(codes.includes('fee_exceeds_share'));
  assert.ok(codes.includes('missing_change'));
});

test('transaction: ordinary payment with change passes', () => {
  const r = assertSafeTransaction({
    inputs: [{ value: 50_000_000n }],
    outputs: [{ address: TAPROOT, value: 10_000_000n }, { address: P2WPKH, value: 39_995_000n }],
    changeAddresses: [P2WPKH],
    vsize: 154,
  });
  assert.equal(r.ok, true);
  assert.equal(r.fee, 5_000);
  assert.equal(r.change, 39_995_000);
  assert.ok(r.feeRate! > 32 && r.feeRate! < 33);
});

test('transaction: fee rate, round fee, fee equal to an output, dust, OP_RETURN value', () => {
  const r = checkTransaction({
    inputs: [{ value: 3 * BTC + 1_100 }],
    outputs: [
      { address: TAPROOT, value: 1 * BTC },
      { address: P2WPKH, value: 1 * BTC, isChange: true },
      { address: P2WSH, value: 100 },
      { script: '6a0461626364', value: 1_000 },
    ],
    vsize: 200,
    policy: { maxFeeSat: 2 * BTC },
  });
  const codes = r.issues.map((i) => i.code);
  for (const c of ['fee_rate_too_high', 'round_fee', 'fee_equals_output', 'dust_output', 'burned_value']) assert.ok(codes.includes(c as never), c);
  assert.ok(!codes.includes('missing_change'));
});

test('transaction: small payment is not blocked by the share rule', () => {
  const r = checkTransaction({ inputs: [{ value: 20_000 }], outputs: [{ address: TAPROOT, value: 15_000 }] });
  assert.equal(r.ok, true);
});

test('transaction: outputs exceeding inputs', () => {
  assert.equal(checkTransaction({ inputs: [{ value: 1_000 }], outputs: [{ address: TAPROOT, value: 2_000 }] }).issues[0].code, 'outputs_exceed_inputs');
});

test('psbt: bitcoinjs-lib Psbt with witnessUtxo', () => {
  const prevScript = bitcoin.address.toOutputScript(P2WPKH);
  const psbt = new bitcoin.Psbt();
  psbt.addInput({ hash: bytes(32, 1), index: 0, witnessUtxo: { script: prevScript, value: 23_25n * 1_000_000n } });
  psbt.addOutput({ script: Uint8Array.from([0x51, 20, ...bytes(20)]), value: 5_000_000n });
  const r = checkPsbt(psbt);
  assert.equal(r.ok, false);
  assert.ok(r.issues.some((i) => i.code === 'unsafe_output'));
  assert.ok(r.issues.some((i) => i.code === 'missing_change'));
  assert.throws(() => assertSafePsbt(psbt), FeeGuardError);

  const good = new bitcoin.Psbt();
  good.addInput({ hash: bytes(32, 1), index: 0, witnessUtxo: { script: prevScript, value: 1_000_000n } });
  good.addOutput({ address: TAPROOT, value: 400_000n });
  good.addOutput({ address: P2WPKH, value: 598_000n });
  assert.equal(assertSafePsbt(good, { changeAddresses: [P2WPKH] }).fee, 2_000);
});

test('psbt: nonWitnessUtxo value is read from the previous transaction', () => {
  const prev = new bitcoin.Transaction();
  prev.addInput(bytes(32, 2), 0);
  prev.addOutput(bitcoin.address.toOutputScript(P2WPKH), 111n);
  prev.addOutput(bitcoin.address.toOutputScript('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'), 777_000n);
  assert.equal(outputValueFromRawTx(prev.toBuffer(), 1), 777_000);
  const psbt = new bitcoin.Psbt();
  psbt.addInput({ hash: prev.getHash(), index: 1, nonWitnessUtxo: prev.toBuffer() });
  psbt.addOutput({ address: TAPROOT, value: 770_000n });
  assert.equal(checkPsbt(psbt).fee, 7_000);
});

// Backs the README section on setMaximumFeeRate(): if bitcoinjs-lib changes its check, this fails.
test('psbt: catches what the default bitcoinjs-lib fee-rate limit lets through', () => {
  const keyPair = ECPairFactory(ecc).fromPrivateKey(bytes(32));
  const own = bitcoin.payments.p2wpkh({ pubkey: keyPair.publicKey }).output!;
  const build = (inputs: number, value: bigint, script: Uint8Array, sent: bigint) => {
    const psbt = new bitcoin.Psbt();
    for (let i = 0; i < inputs; i++) {
      psbt.addInput({ hash: '11'.repeat(32), index: i, witnessUtxo: { script: own, value } });
    }
    psbt.addOutput({ script, value: sent });
    return psbt;
  };
  const extract = (psbt: bitcoin.Psbt) => {
    psbt.signAllInputs(keyPair);
    psbt.finalizeAllInputs();
    return psbt.extractTransaction();
  };

  // 100 inputs of 0.01 BTC, 0.7 BTC sent, change forgotten: 0.3 BTC fee
  const batch = build(100, 1_000_000n, own, 70_000_000n);
  const codes = checkPsbt(batch).issues.map((i) => i.code);
  assert.ok(codes.includes('fee_too_high') && codes.includes('missing_change'));
  assert.doesNotThrow(() => extract(batch));
  assert.ok(batch.getFeeRate() > 4_000 && batch.getFeeRate() < 5_000);

  // Version 1 program of 20 bytes, ordinary fee
  const unlocked = build(1, 1_005_000n, Uint8Array.from([0x51, 0x14, ...bytes(20)]), 1_000_000n);
  assert.throws(() => assertSafePsbt(unlocked), FeeGuardError);
  assert.doesNotThrow(() => extract(unlocked));

  // setMaximumFeeRate() does its own job once it is set lower
  const limited = build(100, 1_000_000n, own, 70_000_000n);
  limited.setMaximumFeeRate(500);
  assert.throws(() => extract(limited), /setMaximumFeeRate/);
});
