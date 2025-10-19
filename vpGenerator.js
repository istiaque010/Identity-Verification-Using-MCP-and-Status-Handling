// vpGenerator.js
// Build a W3C Verifiable Presentation (VP) with selective disclosure.
// Article-aligned: SHA3-256 vpRoot from selected VCs + sessionSalt; vpID from holderDID + sessionSalt; Falcon-512 signature.
// Node 18+.

import fs from "fs";
import path from "path";
import crypto from "crypto";
import { fileURLToPath } from "url";
import { getFalconSigner } from "./falcon-node-wasm.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname  = path.dirname(__filename);

/* ----------------------------- utils ----------------------------- */
function sha3hex(buf) {
  return crypto.createHash("sha3-256").update(buf).digest("hex");
}
function concatHex(hexArr) {
  const bufs = hexArr.map(h => Buffer.from(h, "hex"));
  return Buffer.concat(bufs);
}
function isoNow() { return new Date().toISOString(); }
function randomSalt(bytes = 32) { return crypto.randomBytes(bytes).toString("base64url"); }
function canonicalJSONStringify(obj) {
  return JSON.stringify(sortObj(obj));
}
function sortObj(x) {
  if (Array.isArray(x)) return x.map(sortObj);
  if (x && typeof x === "object") {
    return Object.fromEntries(Object.keys(x).sort().map(k => [k, sortObj(x[k])]));
  }
  return x;
}

/* ------------------------ holder key manager ------------------------ */
/** Stores holder Falcon keys in .holder_keys/falcon-holder-keys.json next to this file */
const HOLDER_KEY_DIR  = path.join(__dirname, ".holder_keys");
const HOLDER_KEY_FILE = path.join(HOLDER_KEY_DIR, "falcon-holder-keys.json");

function ensureDir(p) { if (!fs.existsSync(p)) fs.mkdirSync(p, { recursive: true }); }
function toU8(x) { return x instanceof Uint8Array ? x : new Uint8Array(x); }

/** Minimal base58-btc multibase for exporting public key on the VP proof (optional) */
function base58btc(buf) {
  const ALPH = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  let x = BigInt("0x" + Buffer.from(buf).toString("hex"));
  const base = 58n;
  let out = "";
  while (x > 0n) { const mod = x % base; out = ALPH[Number(mod)] + out; x = x / base; }
  for (let i = 0; i < buf.length && buf[i] === 0; i++) out = "1" + out;
  return out || "1";
}
function exportPublicMultibase(publicKey) { return "z" + base58btc(publicKey); }

/**
 * Get or create holder Falcon keys.
 * NOTE: Replace Ed25519 dev fallback with true Falcon-512 keygen when you plug your lib.
 */
async function getOrCreateHolderKeys() {
  ensureDir(HOLDER_KEY_DIR);
  if (fs.existsSync(HOLDER_KEY_FILE)) {
    const stored = JSON.parse(fs.readFileSync(HOLDER_KEY_FILE, "utf8"));
    return {
      publicKey: toU8(Buffer.from(stored.publicKey, "base64")),
      secretKey: toU8(Buffer.from(stored.secretKey, "base64"))
    };
  }

  // DEV FALLBACK: use Ed25519 so you can run end-to-end immediately.
  //  Replace with Falcon-512 generation in production.
  const cryptoMod = await import("crypto");
  const { publicKey, privateKey } = cryptoMod.generateKeyPairSync("ed25519");
  const rawPub = publicKey.export({ format: "der", type: "spki" });
  const rawPrv = privateKey.export({ format: "der", type: "pkcs8" });

  const pubRaw = rawPub.slice(-32);
  const prvRaw = rawPrv.slice(-32);

  const keys = { publicKey: Buffer.from(pubRaw), secretKey: Buffer.from(prvRaw) };
  fs.writeFileSync(HOLDER_KEY_FILE, JSON.stringify({
    publicKey: keys.publicKey.toString("base64"),
    secretKey: keys.secretKey.toString("base64")
  }, null, 2));

  return { publicKey: new Uint8Array(keys.publicKey), secretKey: new Uint8Array(keys.secretKey) };
}

/* ------------------------- core VP functions ------------------------- */

/**
 * Load a VC JSON and pull minimal parts needed:
 *  - id
 *  - commitments.vcRoot
 *  - claimDigests (for filtering disclosed claims)
 */
function loadVC(vcPath) {
  const raw = fs.readFileSync(vcPath, "utf8");
  const vc = JSON.parse(raw);
  const vcRoot = vc?._commitments?.vcRoot;
  if (!vcRoot) throw new Error(`Missing _commitments.vcRoot in ${vcPath}`);
  const id = vc?.id || `urn:vc:${path.basename(vcPath)}`;
  const claimDigests = vc?.credentialSubject?.claimDigests || [];
  return { id, vcRoot, claimDigests, full: vc };
}

/**
 * Build disclosure metadata for a given list of claim names.
 * Keeps only entries whose 'name' is in disclosedNames.
 */
function pickDisclosures(claimDigests, disclosedNames) {
  if (!Array.isArray(disclosedNames) || disclosedNames.length === 0) return [];
  const set = new Set(disclosedNames.map(String));
  return claimDigests.filter(cd => set.has(cd.name));
}

/**
 * Create a VP from selected VCs with selective disclosure.
 * @param {Object} p
 * @param {string} p.holderDID
 * @param {Array<{id:string, vcRoot:string, claimDigests:Array<{name:string,hash:string}>, full:any}>} p.vcs
 * @param {Array<string>} [p.discloseNames] - claim names to disclose (by name across all VCs)
 * @param {string} [p.sessionSalt] - optional; random if omitted
 * @param {string} [p.verificationMethod] - holder DID URL for 'authentication' purpose
 * @returns {Promise<{vp:object, vpRoot:string, vpID:string, sessionSalt:string}>}
 */
async function buildVP({ holderDID, vcs, discloseNames = [], sessionSalt = randomSalt(), verificationMethod }) {
  if (!holderDID) throw new Error("holderDID required");
  if (!Array.isArray(vcs) || vcs.length === 0) throw new Error("at least one VC is required");

  // vpRoot = SHA3(vcRoot1 || ... || vcRootk || sessionSalt)
  const vcRoots = vcs.map(v => v.vcRoot);
  const vpRoot = sha3hex(Buffer.concat([
    concatHex(vcRoots),
    Buffer.from(String(sessionSalt))
  ]));

  // vpID = SHA3(holderDID || sessionSalt)
  const vpID = sha3hex(Buffer.from(String(holderDID) + String(sessionSalt)));

  // Build VP structure (W3C)
  const created = isoNow();
  const baseContext = [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/security/data-integrity/v2"
  ];

  // Selective disclosure metadata per VC
  const disclosed = vcs.map(vc => ({
    vcId: vc.id,
    disclosedDigests: pickDisclosures(vc.claimDigests, discloseNames)
  }));

  const vp = {
    "@context": [...baseContext],
    type: ["VerifiablePresentation"],
    holder: holderDID,
    // We include minimal per-VC references for verifier correlation (no raw PII)
    verifiableCredential: vcs.map(vc => ({
      id: vc.id,
      commitments: { vcRoot: vc.vcRoot }
    })),
    presentationSubmission: {
      // non-normative convenience block for MPC/verification flow
      disclosedDigests: disclosed,           // {vcId, [ {name, hash}, ... ]}
      sessionSalt
    }
  };

  // Sign vpRoot with holder Falcon-512
  const { publicKey, secretKey } = await getOrCreateHolderKeys();
  const signer = await getFalconSigner({ publicKey, secretKey });
  const sig = await signer.sign(Buffer.from(vpRoot, "hex"));

  vp.proof = {
    type: "DataIntegrityProof",
    cryptosuite: "falcon-512",
    created,
    proofPurpose: "authentication",
    verificationMethod: verificationMethod || `${holderDID}#falcon-key-1`,
    proofValue: Buffer.from(sig).toString("base64url"),
    verificationTarget: "vpRoot",
    targetHash: vpRoot,
    publicKeyMultibase: exportPublicMultibase(publicKey)
  };

  return { vp, vpRoot, vpID, sessionSalt };
}

/* ------------------------------- CLI ------------------------------- */
/*
Usage:
  node vpGenerator.js <holderDID> <out.json> --disclose name1,name2,... <vc1.json> [vc2.json] [vc3.json]

Examples:
  node vpGenerator.js did:example:holderABC vp_out.json --disclose fullName,nationality vc_out_residence.json vc_out_passport.json
  node vpGenerator.js did:example:holderABC vp_out.json vc_out_driving.json
*/
if (import.meta.url === `file://${__filename}`) {
  (async () => {
    const args = process.argv.slice(2);
    if (args.length < 2) {
      console.error("Usage: node vpGenerator.js <holderDID> <out.json> --disclose name1,name2,... <vc1.json> [vc2.json] [vc3.json]");
      process.exit(1);
    }

    let holderDID = args[0];
    let outPath   = args[1];

    let discloseNames = [];
    let vcPaths = [];

    const DISCLOSE_FLAG_IDX = args.indexOf("--disclose");
    if (DISCLOSE_FLAG_IDX !== -1) {
      const list = args[DISCLOSE_FLAG_IDX + 1] || "";
      discloseNames = list.split(",").map(s => s.trim()).filter(Boolean);
      vcPaths = args.slice(DISCLOSE_FLAG_IDX + 2);
    } else {
      vcPaths = args.slice(2);
    }

    if (vcPaths.length === 0) {
      console.error("Please specify at least one VC JSON file.");
      process.exit(1);
    }

    const vcs = vcPaths.map(p => {
      const abs = path.isAbsolute(p) ? p : path.join(process.cwd(), p);
      return loadVC(abs);
    });

    const { vp } = await buildVP({
      holderDID,
      vcs,
      discloseNames
    });

    const outAbs = path.isAbsolute(outPath) ? outPath : path.join(process.cwd(), outPath);
    fs.writeFileSync(outAbs, canonicalJSONStringify(vp));
    console.log(` VP written: ${outAbs}`);
  })().catch(e => {
    console.error(" Error:", e);
    process.exit(1);
  });
}

export { buildVP, loadVC };
