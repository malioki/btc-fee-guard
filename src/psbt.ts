import { assertSafeTransaction, checkTransaction, type CheckResult, type Policy } from './check.js';
import type { Network } from './outputs.js';

/**
 * The parts of a bitcoinjs-lib Psbt this package reads. Any object of this shape works, so
 * bitcoinjs-lib is not a dependency (v6 uses number values, v7 bigint; both are accepted).
 */
export interface PsbtLike {
  data: {
    inputs: {
      witnessUtxo?: { value: number | bigint };
      nonWitnessUtxo?: Uint8Array;
    }[];
  };
  txInputs: { index: number }[];
  txOutputs: { script: Uint8Array; value: number | bigint; address?: string }[];
}

export interface PsbtOptions {
  network?: Network;
  /** Your own addresses; outputs to them count as change. */
  changeAddresses?: string[];
  /** Output indexes that are change, if you know them. */
  changeOutputs?: number[];
  /** Virtual size, if known (after signing: tx.virtualSize()). */
  vsize?: number;
  policy?: Partial<Policy>;
}

function readVarint(b: Uint8Array, i: number): [number, number] {
  const n = b[i];
  if (n < 0xfd) return [n, i + 1];
  const size = n === 0xfd ? 2 : n === 0xfe ? 4 : 8;
  let v = 0;
  for (let k = size - 1; k >= 0; k--) v = v * 256 + b[i + 1 + k];
  return [v, i + 1 + size];
}

/** Value of output `vout` of a raw (non-witness or witness) transaction. */
export function outputValueFromRawTx(raw: Uint8Array, vout: number): number {
  let i = 4;
  if (raw[i] === 0 && raw[i + 1] === 1) i += 2;
  let nin: number;
  [nin, i] = readVarint(raw, i);
  for (let k = 0; k < nin; k++) {
    i += 36;
    let len: number;
    [len, i] = readVarint(raw, i);
    i += len + 4;
  }
  let nout: number;
  [nout, i] = readVarint(raw, i);
  if (vout >= nout) throw new Error(`previous transaction has no output ${vout}`);
  for (let k = 0; k < nout; k++) {
    let value = 0;
    for (let j = 7; j >= 0; j--) value = value * 256 + raw[i + j];
    let len: number;
    [len, i] = readVarint(raw, i + 8);
    if (k === vout) return value;
    i += len;
  }
  throw new Error('unreachable');
}

function toSpec(psbt: PsbtLike, opts: PsbtOptions) {
  const inputs = psbt.data.inputs.map((input, idx) => {
    if (input.witnessUtxo) return { value: input.witnessUtxo.value };
    if (input.nonWitnessUtxo) return { value: outputValueFromRawTx(input.nonWitnessUtxo, psbt.txInputs[idx].index) };
    throw new Error(`input ${idx} has neither witnessUtxo nor nonWitnessUtxo: its value is unknown, so the fee cannot be checked`);
  });
  const changeIdx = new Set(opts.changeOutputs ?? []);
  const outputs = psbt.txOutputs.map((o, idx) => ({
    value: o.value,
    script: o.script,
    isChange: changeIdx.has(idx) || Boolean(o.address && opts.changeAddresses?.includes(o.address)),
  }));
  return { inputs, outputs, vsize: opts.vsize, network: opts.network, policy: opts.policy };
}

/** checkTransaction for a bitcoinjs-lib Psbt. */
export function checkPsbt(psbt: PsbtLike, opts: PsbtOptions = {}): CheckResult {
  return checkTransaction(toSpec(psbt, opts));
}

/** Throws FeeGuardError if the Psbt fails any rule. Call before signing or finalizing. */
export function assertSafePsbt(psbt: PsbtLike, opts: PsbtOptions = {}): CheckResult {
  return assertSafeTransaction(toSpec(psbt, opts));
}
