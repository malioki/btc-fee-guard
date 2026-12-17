export { checkAddress, checkScript, classifyWitness } from './outputs.js';
export type { Network, OutputType, OutputCheck } from './outputs.js';
export { checkTransaction, assertSafeTransaction, FeeGuardError, DEFAULT_POLICY } from './check.js';
export type { TxSpec, OutputSpec, Policy, Issue, IssueCode, CheckResult, Sats } from './check.js';
export { checkPsbt, assertSafePsbt, outputValueFromRawTx } from './psbt.js';
export type { PsbtLike, PsbtOptions } from './psbt.js';
export { decodeSegwit, decodeBase58Check } from './encoding.js';
