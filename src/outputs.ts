import { decodeBase58Check, decodeSegwit, hexToBytes } from './encoding.js';

export type Network = 'mainnet' | 'testnet' | 'signet' | 'regtest';

export type OutputType =
  | 'p2pkh'
  | 'p2sh'
  | 'p2wpkh'
  | 'p2wsh'
  | 'p2tr'
  | 'p2a'
  | 'op_return'
  | 'p2pk'
  | 'multisig'
  | 'anyone_can_spend'
  | 'unspendable'
  | 'nonstandard';

export interface OutputCheck {
  type: OutputType;
  /** false when sending here loses the money: anyone can take it, or no one ever can. */
  safe: boolean;
  /** Why it is unsafe or unusual, in one sentence. Empty for ordinary outputs. */
  reason: string;
  witnessVersion?: number;
  programLength?: number;
}

const HRP: Record<Network, string> = { mainnet: 'bc', testnet: 'tb', signet: 'tb', regtest: 'bcrt' };
const P2PKH: Record<Network, number> = { mainnet: 0x00, testnet: 0x6f, signet: 0x6f, regtest: 0x6f };
const P2SH: Record<Network, number> = { mainnet: 0x05, testnet: 0xc4, signet: 0xc4, regtest: 0xc4 };
const P2A_PROGRAM = [0x4e, 0x73];

const ok = (type: OutputType): OutputCheck => ({ type, safe: true, reason: '' });

/** Classifies a witness program by version and length. */
export function classifyWitness(version: number, program: Uint8Array): OutputCheck {
  const len = program.length;
  const base = { witnessVersion: version, programLength: len };
  if (version === 0) {
    if (len === 20) return { ...ok('p2wpkh'), ...base };
    if (len === 32) return { ...ok('p2wsh'), ...base };
    return {
      type: 'unspendable', safe: false, ...base,
      reason: `Witness version 0 program of ${len} bytes (must be 20 or 32): consensus makes this output unspendable forever.`,
    };
  }
  if (version === 1 && len === 32) return { ...ok('p2tr'), ...base };
  if (version === 1 && len === 2 && program[0] === P2A_PROGRAM[0] && program[1] === P2A_PROGRAM[1]) {
    return { ...ok('p2a'), ...base, reason: 'Pay-to-anchor: anyone can spend it by design (fee bumping).' };
  }
  return {
    type: 'anyone_can_spend', safe: false, ...base,
    reason: version === 1
      ? `Witness version 1 program of ${len} bytes instead of 32: this is not Taproot, and anyone can spend it.`
      : `Witness version ${version} is not defined yet: until a soft fork defines it, anyone can spend this output.`,
  };
}

/** Checks a destination address. Throws on nothing; an invalid address is reported as unsafe. */
export function checkAddress(address: string, network: Network = 'mainnet'): OutputCheck {
  const sw = decodeSegwit(address);
  if (sw) {
    if (sw.hrp !== HRP[network]) {
      return { type: 'nonstandard', safe: false, reason: `Address is for another network (prefix ${sw.hrp}1, expected ${HRP[network]}1).` };
    }
    return classifyWitness(sw.version, sw.program);
  }
  const b58 = decodeBase58Check(address);
  if (b58 && b58.length === 21) {
    if (b58[0] === P2PKH[network]) return ok('p2pkh');
    if (b58[0] === P2SH[network]) return ok('p2sh');
    return { type: 'nonstandard', safe: false, reason: 'Base58 address with a version byte for another network.' };
  }
  return { type: 'nonstandard', safe: false, reason: 'Not a valid Bitcoin address (bad checksum or format).' };
}

/** Checks a raw output script (scriptPubKey), as hex or bytes. */
export function checkScript(script: string | Uint8Array): OutputCheck {
  const s = typeof script === 'string' ? hexToBytes(script) : script;
  const n = s.length;
  if (n === 25 && s[0] === 0x76 && s[1] === 0xa9 && s[2] === 0x14 && s[23] === 0x88 && s[24] === 0xac) return ok('p2pkh');
  if (n === 23 && s[0] === 0xa9 && s[1] === 0x14 && s[22] === 0x87) return ok('p2sh');
  if (n >= 1 && s[0] === 0x6a) return { ...ok('op_return'), reason: 'OP_RETURN data output: any value sent here is burned.' };
  if (n >= 4 && n <= 42 && (s[0] === 0x00 || (s[0] >= 0x51 && s[0] <= 0x60)) && s[1] === n - 2 && s[1] >= 2) {
    return classifyWitness(s[0] === 0 ? 0 : s[0] - 0x50, s.slice(2));
  }
  if ((n === 35 && s[0] === 33 && s[34] === 0xac) || (n === 67 && s[0] === 65 && s[66] === 0xac)) return ok('p2pk');
  if (n >= 37 && s[n - 1] === 0xae && s[0] >= 0x51 && s[0] <= 0x53) return ok('multisig');
  if (n === 0) return { type: 'anyone_can_spend', safe: false, reason: 'Empty output script: anyone can spend it.' };
  if (n === 1 && s[0] >= 0x51 && s[0] <= 0x60) {
    return { type: 'anyone_can_spend', safe: false, reason: 'Script is a bare true value: anyone can spend it.' };
  }
  return { type: 'nonstandard', safe: false, reason: 'Non-standard output script: nodes will not relay it and it may be unspendable or spendable by anyone.' };
}
