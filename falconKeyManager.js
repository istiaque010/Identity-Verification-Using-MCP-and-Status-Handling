// falconKeyManager.js
// Minimal key management: generates and persists keys once, reuses thereafter.
// Exposes Uint8Array keys and a multibase exporter for embedding in VC proofs.

import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname  = path.dirname(__filename);

const KEY_DIR  = path.join(__dirname, ".issuer_keys");
const KEY_FILE = path.join(KEY_DIR, "falcon-issuer-keys.json");

/**
 * In production: generate Falcon-512 keys and store as raw bytes.
 * Here we emulate with 32-byte seed semantics (replace with real Falcon keys).
 */
function ensureDir(p) {
  if (!fs.existsSync(p)) fs.mkdirSync(p, { recursive: true });
}

function toU8(x) {
  return x instanceof Uint8Array ? x : new Uint8Array(x);
}

/** Base58-btc multibase encoder (tiny) for public key export */
function base58btc(buf) {
  const ALPH = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  let x = BigInt("0x" + Buffer.from(buf).toString("hex"));
  const base = BigInt(58);
  let out = "";
  while (x > 0n) {
    const mod = x % base;
    out = ALPH[Number(mod)] + out;
    x = x / base;
  }
  // leading zeros
  for (let i = 0; i < buf.length && buf[i] === 0; i++) out = "1" + out;
  return out || "1";
}

/** Export public key as multibase (z…) */
export function exportPublicMultibase(publicKey) {
  const b58 = base58btc(publicKey);
  return "z" + b58;
}

/**
 * Get or create Falcon keys.
 * Return shape: { publicKey: Uint8Array, secretKey: Uint8Array }
 * Replace the generation with real Falcon-512 keygen when you plug in your lib.
 */
export async function getOrCreateFalconKeys() {
  ensureDir(KEY_DIR);

  if (fs.existsSync(KEY_FILE)) {
    const stored = JSON.parse(fs.readFileSync(KEY_FILE, "utf8"));
    return {
      publicKey:  toU8(Buffer.from(stored.publicKey, "base64")),
      secretKey:  toU8(Buffer.from(stored.secretKey, "base64"))
    };
    }

  // TODO: replace with real Falcon-512 key generation
  // Dev fallback: generate an Ed25519 pair to keep the pipeline runnable.
  // WARNING: Replace with Falcon in production.
  const crypto = await import("crypto");
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const rawPub = publicKey.export({ format: "der", type: "spki" });
  const rawPrv = privateKey.export({ format: "der", type: "pkcs8" });

  // Extract 32-byte raw keys from DER (quick-and-dirty parser for dev)
  const pubRaw = rawPub.slice(-32);
  const prvRaw = rawPrv.slice(-32);

  const keys = {
    publicKey: Buffer.from(pubRaw),
    secretKey: Buffer.from(prvRaw)
  };

  fs.writeFileSync(KEY_FILE, JSON.stringify({
    publicKey: keys.publicKey.toString("base64"),
    secretKey: keys.secretKey.toString("base64")
  }, null, 2));

  return { publicKey: new Uint8Array(keys.publicKey), secretKey: new Uint8Array(keys.secretKey) };
}
