import { checkAddress, checkScript, type Network, type OutputCheck } from './outputs.js';

export type Sats = number | bigint;

export interface OutputSpec {
  value: Sats;
  /** Destination address. Give either address or script. */
  address?: string;
  /** Raw scriptPubKey, hex or bytes. */
  script?: string | Uint8Array;
  /** Marks the change output going back to your own wallet. */
  isChange?: boolean;
}

export interface Policy {
  /** Highest fee rate you would ever pay, sat/vB. Default 1,000. */
  maxFeeRate: number;
  /** Highest absolute fee, sats. Default 1,000,000 (0.01 BTC). */
  maxFeeSat: number;
  /** Highest fee as a share of the amount sent to others (change excluded). Default 0.05. */
  maxFeeShare: number;
  /** The share rule only applies above this fee, sats, so small payments are not blocked. Default 20,000. */
  shareFloorSat: number;
  /** Outputs below this many sats are reported as dust. Default 330. */
  dustSat: number;
}

export const DEFAULT_POLICY: Policy = {
  maxFeeRate: 1_000,
  maxFeeSat: 1_000_000,
  maxFeeShare: 0.05,
  shareFloorSat: 20_000,
  dustSat: 330,
};

export interface TxSpec {
  /** Values of everything being spent, sats. */
  inputs: { value: Sats }[];
  outputs: OutputSpec[];
  /** Virtual size in vbytes, if known (enables the fee-rate rule). */
  vsize?: number;
  network?: Network;
  /** Addresses that belong to you; outputs to them count as change. */
  changeAddresses?: string[];
  policy?: Partial<Policy>;
}

export type IssueCode =
  | 'outputs_exceed_inputs'
  | 'unsafe_output'
  | 'burned_value'
  | 'fee_too_high'
  | 'fee_rate_too_high'
  | 'fee_exceeds_share'
  | 'missing_change'
  | 'round_fee'
  | 'fee_equals_output'
  | 'dust_output';

export interface Issue {
  code: IssueCode;
  severity: 'error' | 'warning';
  message: string;
  /** Index of the output the issue is about, if any. */
  output?: number;
}

export interface CheckResult {
  /** true when there are no errors (warnings may remain). */
  ok: boolean;
  fee: number;
  feeRate?: number;
  /** Sum of outputs to others (change excluded). */
  sent: number;
  change: number;
  outputs: (OutputCheck & { value: number; isChange: boolean })[];
  issues: Issue[];
}

const btc = (sat: number) => `${(sat / 1e8).toLocaleString('en-US', { maximumFractionDigits: 8 })} BTC`;

/** Runs every rule and returns the full picture. Never throws for a bad transaction. */
export function checkTransaction(tx: TxSpec): CheckResult {
  const policy = { ...DEFAULT_POLICY, ...tx.policy };
  const network = tx.network ?? 'mainnet';
  const own = new Set(tx.changeAddresses ?? []);
  const issues: Issue[] = [];
  const add = (severity: Issue['severity'], code: IssueCode, message: string, output?: number) =>
    issues.push({ severity, code, message, ...(output === undefined ? {} : { output }) });

  const totalIn = tx.inputs.reduce((s, i) => s + Number(i.value), 0);
  const outputs = tx.outputs.map((o, idx) => {
    const value = Number(o.value);
    const check: OutputCheck = o.address !== undefined
      ? checkAddress(o.address, network)
      : o.script !== undefined
        ? checkScript(o.script)
        : { type: 'nonstandard', safe: false, reason: 'Output has neither an address nor a script.' };
    const isChange = Boolean(o.isChange || (o.address && own.has(o.address)));
    if (!check.safe) add('error', 'unsafe_output', `Output ${idx}: ${check.reason}`, idx);
    if (check.type === 'op_return' && value > 0) add('error', 'burned_value', `Output ${idx} sends ${btc(value)} to OP_RETURN, where it is burned.`, idx);
    if (check.safe && check.type !== 'op_return' && check.type !== 'p2a' && value > 0 && value < policy.dustSat) {
      add('warning', 'dust_output', `Output ${idx} is ${value} sats, below the dust limit of ${policy.dustSat}.`, idx);
    }
    return { ...check, value, isChange };
  });

  const totalOut = outputs.reduce((s, o) => s + o.value, 0);
  const fee = totalIn - totalOut;
  const change = outputs.filter((o) => o.isChange).reduce((s, o) => s + o.value, 0);
  const sent = totalOut - change;
  const feeRate = tx.vsize ? fee / tx.vsize : undefined;
  const hasChange = outputs.some((o) => o.isChange);

  if (fee < 0) {
    add('error', 'outputs_exceed_inputs', `Outputs (${btc(totalOut)}) exceed inputs (${btc(totalIn)}).`);
  } else {
    let feeError = false;
    if (fee > policy.maxFeeSat) {
      feeError = true;
      add('error', 'fee_too_high', `Fee is ${btc(fee)}, above the limit of ${btc(policy.maxFeeSat)}.`);
    }
    if (feeRate !== undefined && feeRate > policy.maxFeeRate) {
      feeError = true;
      add('error', 'fee_rate_too_high', `Fee rate is ${feeRate.toFixed(1)} sat/vB, above the limit of ${policy.maxFeeRate}.`);
    }
    if (sent > 0 && fee > policy.shareFloorSat && fee > sent * policy.maxFeeShare) {
      feeError = true;
      add('error', 'fee_exceeds_share', `Fee is ${((fee / sent) * 100).toFixed(1)}% of the ${btc(sent)} being sent (limit ${(policy.maxFeeShare * 100).toFixed(1)}%).`);
    }
    if (feeError && !hasChange) {
      add('warning', 'missing_change', 'No change output: everything not sent goes to the miner. Did you forget the change?');
    }
    if (fee >= 1_000_000 && fee % 1_000_000 === 0) {
      add('warning', 'round_fee', `Fee is a round ${btc(fee)}: an amount typed into the fee field, or units mixed up?`);
    }
    if (fee >= 10_000) {
      const same = outputs.findIndex((o) => o.value === fee);
      if (same !== -1) add('warning', 'fee_equals_output', `Fee equals the value of output ${same}: was an amount used as the fee?`, same);
    }
  }

  return { ok: !issues.some((i) => i.severity === 'error'), fee, feeRate, sent, change, outputs, issues };
}

export class FeeGuardError extends Error {
  readonly issues: Issue[];
  readonly result: CheckResult;
  constructor(result: CheckResult) {
    const errors = result.issues.filter((i) => i.severity === 'error');
    super(`btc-fee-guard blocked the transaction: ${errors.map((e) => e.message).join(' ')}`);
    this.name = 'FeeGuardError';
    this.issues = result.issues;
    this.result = result;
  }
}

/** Throws FeeGuardError if any rule fails. Call it right before signing or broadcasting. */
export function assertSafeTransaction(tx: TxSpec): CheckResult {
  const result = checkTransaction(tx);
  if (!result.ok) throw new FeeGuardError(result);
  return result;
}
