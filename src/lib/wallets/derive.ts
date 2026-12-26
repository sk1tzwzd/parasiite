import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { createECDH, createHash, createHmac, createPrivateKey, createPublicKey } from "node:crypto";

const EVM_BASE = "m/44'/60'/0'/0";
const BTC_BASE = "m/84'/0'/0'/0";
const TRON_BASE = "m/44'/195'/0'/0";
const SOLANA_PATH = "m/44'/501'/0'/0'";

export type DerivedAddress = { chain: "evm" | "btc" | "tron" | "solana"; path: string; address: string };

function keccakHex(data: Uint8Array): string {
  return createHash("keccak-256").update(data).digest("hex");
}

function evmAddressFromPrivate(privateKey: Uint8Array): string {
  const ecdh = createECDH("secp256k1");
  ecdh.setPrivateKey(Buffer.from(privateKey));
  const publicKey = ecdh.getPublicKey(null, "uncompressed").subarray(1);
  return `0x${keccakHex(publicKey).slice(-40)}`;
}

function hash160(data: Uint8Array): Buffer {
  const sha = createHash("sha256").update(data).digest();
  return createHash("ripemd160").update(sha).digest();
}

const BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function bech32Polymod(values: number[]): number {
  const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const value of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= generators[i]!;
  }
  return chk;
}
function bech32HrpExpand(hrp: string): number[] {
  return [...hrp].map((char) => char.charCodeAt(0) >> 5).concat(0, ...[...hrp].map((char) => char.charCodeAt(0) & 31));
}
function convertBits(data: Uint8Array, from: number, to: number): number[] {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  for (const byte of data) {
    acc = (acc << from) | byte;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >>> bits) & ((1 << to) - 1));
    }
  }
  if (bits > 0) out.push((acc << (to - bits)) & ((1 << to) - 1));
  return out;
}
function btcP2wpkh(publicKey: Uint8Array): string {
  const hrp = "bc";
  const data = [0, ...convertBits(hash160(publicKey), 8, 5)];
  const checksum = bech32Polymod([...bech32HrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0]) ^ 1;
  const words = [...data, ...Array.from({ length: 6 }, (_, index) => (checksum >>> (5 * (5 - index))) & 31)];
  return `${hrp}1${words.map((word) => BECH32[word]).join("")}`;
}

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58Encode(payload: Uint8Array): string {
  let value = BigInt(`0x${Buffer.from(payload).toString("hex") || "0"}`);
  let encoded = "";
  while (value > BigInt(0)) {
    encoded = BASE58[Number(value % BigInt(58))] + encoded;
    value /= BigInt(58);
  }
  for (const byte of payload) {
    if (byte === 0) encoded = `1${encoded}`;
    else break;
  }
  return encoded;
}
function base58Check(payload: Uint8Array): string {
  const checksum = createHash("sha256").update(createHash("sha256").update(payload).digest()).digest().subarray(0, 4);
  return base58Encode(Buffer.concat([Buffer.from(payload), checksum]));
}
function tronAddressFromPrivate(privateKey: Uint8Array): string {
  const ecdh = createECDH("secp256k1");
  ecdh.setPrivateKey(Buffer.from(privateKey));
  const publicKey = ecdh.getPublicKey(null, "uncompressed").subarray(1);
  const payload = Buffer.concat([Buffer.from([0x41]), Buffer.from(keccakHex(publicKey).slice(-40), "hex")]);
  return base58Check(payload);
}

type Slip10Node = { key: Buffer; chainCode: Buffer };

/** SLIP-0010 ed25519 master node. */
function slip10Master(seed: Uint8Array): Slip10Node {
  const digest = createHmac("sha512", "ed25519 seed").update(seed).digest();
  return { key: digest.subarray(0, 32), chainCode: digest.subarray(32) };
}

/** SLIP-0010 hardened child. Ed25519 supports hardened derivation only. */
function slip10Hardened(parent: Slip10Node, index: number): Slip10Node {
  if (!Number.isInteger(index) || index < 0 || index >= 0x80000000) throw new Error("Invalid hardened index.");
  const data = Buffer.alloc(37);
  data[0] = 0;
  parent.key.copy(data, 1);
  data.writeUInt32BE((index | 0x80000000) >>> 0, 33);
  const digest = createHmac("sha512", parent.chainCode).update(data).digest();
  return { key: digest.subarray(0, 32), chainCode: digest.subarray(32) };
}

function solanaAddressFromSeed(seed: Uint8Array): string {
  const privateKey = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seed)]),
    format: "der",
    type: "pkcs8",
  });
  const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  return base58Encode(spki.subarray(spki.length - 32));
}

/** Canonical Phantom/wallet path: m/44'/501'/0'/0' (all hardened). */
function solanaAddressFromMnemonic(seed: Uint8Array): string {
  let node = slip10Master(seed);
  for (const index of [44, 501, 0, 0]) node = slip10Hardened(node, index);
  return solanaAddressFromSeed(node.key);
}

export function deriveMnemonicAddresses(mnemonic: string, evmCount = 3): DerivedAddress[] {
  const phrase = mnemonic.trim().replace(/\s+/g, " ");
  if (!validateMnemonic(phrase, wordlist)) throw new Error("Invalid BIP39 mnemonic (checksum or word list).");
  const seed = mnemonicToSeedSync(phrase);
  const root = HDKey.fromMasterSeed(seed);
  const out: DerivedAddress[] = [];
  for (let index = 0; index < Math.max(1, Math.min(evmCount, 5)); index++) {
    const path = `${EVM_BASE}/${index}`;
    const node = root.derive(path);
    if (!node.privateKey) continue;
    out.push({ chain: "evm", path, address: evmAddressFromPrivate(node.privateKey) });
  }
  const btc = root.derive(`${BTC_BASE}/0`);
  if (btc.publicKey) out.push({ chain: "btc", path: `${BTC_BASE}/0`, address: btcP2wpkh(btc.publicKey) });
  const tron = root.derive(`${TRON_BASE}/0`);
  if (tron.privateKey) out.push({ chain: "tron", path: `${TRON_BASE}/0`, address: tronAddressFromPrivate(tron.privateKey) });
  out.push({ chain: "solana", path: SOLANA_PATH, address: solanaAddressFromMnemonic(seed) });
  return out;
}

export function deriveExtendedKeyAddresses(xprv: string, evmCount = 3): DerivedAddress[] {
  const root = HDKey.fromExtendedKey(xprv.trim());
  const out: DerivedAddress[] = [];
  for (let index = 0; index < Math.max(1, Math.min(evmCount, 5)); index++) {
    const node = root.derive(`m/${index}`);
    if (!node.privateKey) continue;
    out.push({ chain: "evm", path: `m/${index}`, address: evmAddressFromPrivate(node.privateKey) });
  }
  return out;
}

export function deriveEvmAddressFromKey(privateKeyHex: string): string {
  const raw = privateKeyHex.replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/i.test(raw)) throw new Error("Invalid EVM private key length.");
  return evmAddressFromPrivate(Buffer.from(raw, "hex"));
}

export function looksLikeKeystore(text: string): boolean {
  return /"crypto"\s*:/.test(text) && /"cipher"\s*:/.test(text) && /"ciphertext"\s*:/.test(text);
}

// ── Key-bearing derivation for auto-check / auto-sweep ─────────────────────

export type DerivedAccount = {
  chain: "evm" | "btc" | "tron" | "solana";
  /** Address encoding variant: evm/btc-p2wpkh/btc-p2pkh/tron/solana. */
  variant: string;
  path: string;
  address: string;
  privateKey: Buffer;
  publicKey?: Buffer;
};

function btcP2pkh(publicKey: Uint8Array): string {
  return base58Check(Buffer.concat([Buffer.from([0x00]), hash160(publicKey)]));
}

function solanaKeyFromMnemonic(seed: Uint8Array, index: number): Buffer {
  let node = slip10Master(seed);
  for (const i of [44, 501, index, 0]) node = slip10Hardened(node, i);
  return node.key;
}

/** Derive private keys + addresses across EVM, BTC (BIP84 + BIP44), TRON and Solana. */
export function deriveMnemonicAccounts(
  mnemonic: string,
  counts: { evm?: number; btc?: number; tron?: number; solana?: number } = {},
): DerivedAccount[] {
  const phrase = mnemonic.trim().replace(/\s+/g, " ");
  if (!validateMnemonic(phrase, wordlist)) throw new Error("Invalid BIP39 mnemonic (checksum or word list).");
  const seed = mnemonicToSeedSync(phrase);
  const root = HDKey.fromMasterSeed(seed);
  const evmCount = Math.min(Math.max(counts.evm ?? 5, 1), 20);
  const btcCount = Math.min(Math.max(counts.btc ?? 3, 1), 20);
  const tronCount = Math.min(Math.max(counts.tron ?? 3, 1), 20);
  const solCount = Math.min(Math.max(counts.solana ?? 3, 1), 10);
  const out: DerivedAccount[] = [];
  for (let i = 0; i < evmCount; i++) {
    const path = `${EVM_BASE}/${i}`;
    const node = root.derive(path);
    if (!node.privateKey) continue;
    out.push({ chain: "evm", variant: "evm", path, address: evmAddressFromPrivate(node.privateKey), privateKey: Buffer.from(node.privateKey), publicKey: Buffer.from(node.publicKey ?? []) });
  }
  for (let i = 0; i < btcCount; i++) {
    const p84 = `${BTC_BASE}/${i}`;
    const n84 = root.derive(p84);
    if (n84.privateKey && n84.publicKey) out.push({ chain: "btc", variant: "btc-p2wpkh", path: p84, address: btcP2wpkh(n84.publicKey), privateKey: Buffer.from(n84.privateKey), publicKey: Buffer.from(n84.publicKey) });
    const p44 = `m/44'/0'/0'/0/${i}`;
    const n44 = root.derive(p44);
    if (n44.privateKey && n44.publicKey) out.push({ chain: "btc", variant: "btc-p2pkh", path: p44, address: btcP2pkh(n44.publicKey), privateKey: Buffer.from(n44.privateKey), publicKey: Buffer.from(n44.publicKey) });
  }
  for (let i = 0; i < tronCount; i++) {
    const path = `${TRON_BASE}/${i}`;
    const node = root.derive(path);
    if (!node.privateKey) continue;
    out.push({ chain: "tron", variant: "tron", path, address: tronAddressFromPrivate(node.privateKey), privateKey: Buffer.from(node.privateKey) });
  }
  for (let i = 0; i < solCount; i++) {
    const key = solanaKeyFromMnemonic(seed, i);
    out.push({ chain: "solana", variant: "solana", path: `m/44'/501'/${i}'/0'`, address: solanaAddressFromSeed(key), privateKey: key });
  }
  return out;
}

/** EVM private key (hex) → account. */
export function deriveEvmKeyAccount(privateKeyHex: string): DerivedAccount {
  const raw = privateKeyHex.trim().replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/i.test(raw)) throw new Error("Invalid EVM private key length.");
  const privateKey = Buffer.from(raw, "hex");
  return { chain: "evm", variant: "evm", path: "private-key", address: evmAddressFromPrivate(privateKey), privateKey };
}

/** EVM-style secp256k1 key (hex) → TRON account. */
export function deriveTronKeyAccount(privateKeyHex: string): DerivedAccount {
  const raw = privateKeyHex.trim().replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/i.test(raw)) throw new Error("Invalid TRON private key length.");
  const privateKey = Buffer.from(raw, "hex");
  return { chain: "tron", variant: "tron", path: "private-key", address: tronAddressFromPrivate(privateKey), privateKey };
}

/** Solana secret key (hex, 32-byte seed) → account. */
export function deriveSolanaKeyAccount(secretHex: string): DerivedAccount {
  const raw = secretHex.trim().replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/i.test(raw)) throw new Error("Invalid Solana secret key length.");
  const key = Buffer.from(raw, "hex");
  return { chain: "solana", variant: "solana", path: "secret-key", address: solanaAddressFromSeed(key), privateKey: key };
}
