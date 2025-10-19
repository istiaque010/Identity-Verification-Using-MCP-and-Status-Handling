// vcGenerator.js
// W3C VC issuance with salted-claim hashing (SHA3-256), vcRoot commitment, and Falcon-512 proof.
// Reads claims from a JSON file. Requires Node 18+.

import fs from "fs";
import path from "path";
import crypto from "crypto";
import { fileURLToPath } from "url";
import { getFalconSigner } from "./falcon-node-wasm.js";
import { getOrCreateFalconKeys, exportPublicMultibase } from "./falconKeyManager.js";

/* ---------------------------- helpers ---------------------------- */

const __filename = fileURLToPath(import.meta.url);
const __dirname  = path.dirname(__filename);

function sha3hex(data) {
  return crypto.createHash("sha3-256").update(data).digest("hex");
}
function concatHex(hexArr) {
  const bufs = hexArr.map(h => Buffer.from(h, "hex"));
  return Buffer.concat(bufs);
}
function isoNow() {
  return new Date().toISOString();
}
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
function randomSalt(bytes = 32) {
  return crypto.randomBytes(bytes).toString("base64url");
}

/* --------------------- core (article-aligned) -------------------- */

/**
 * Build salted leaves: leaf_j = SHA3( JSON({n,v}) || s_j )
 * claimsJson: key→value pairs; keys become 'name'
 * If a claim includes { value, salt }, we use given salt; else random.
 */
function buildSaltedLeavesFromClaimsJSON(claimsJson) {
  const entries = Object.entries(claimsJson);
  const leaves = [];
  for (const [name, raw] of entries) {
    let value = raw;
    let salt  = undefined;
    if (raw && typeof raw === "object" && "value" in raw) {
      value = raw.value;
      salt  = raw.salt ?? randomSalt();
    } else {
      salt  = randomSalt();
    }
    const payload = Buffer.from(JSON.stringify({ n: name, v: value }));
    const leafHex = sha3hex(Buffer.concat([payload, Buffer.from(String(salt))]));
    leaves.push({ name, value, salt: String(salt), hash: leafHex });
  }
  return leaves;
}

function computeRoots(leafHashes, globalSalt) {
  const preRootBuf = concatHex(leafHashes);
  const preRoot = preRootBuf.toString("hex");
  const vcRoot  = sha3hex(Buffer.concat([preRootBuf, Buffer.from(String(globalSalt))]));
  return { preRoot, vcRoot };
}

function computeVcID(issuerDID, holderDID, globalSalt) {
  return sha3hex(Buffer.from(String(issuerDID) + String(holderDID) + String(globalSalt)));
}

/**
 * Issue a W3C Verifiable Credential with a Data Integrity proof (Falcon-512) over vcRoot.
 * @param {Object} p
 * @param {string} p.issuerDID
 * @param {string} p.holderDID
 * @param {object} p.credentialClaims - JSON object (from file) for credentialSubject (excluding .id)
 * @param {string} [p.globalSalt] - optional; if not provided, random
 * @param {string} [p.verificationMethod] - issuer DID URL for assertionMethod
 * @param {string[]} [p.context]
 * @param {string[]} [p.types]
 * @returns {Promise<{vc:object, vcRoot:string, preRoot:string, vcID:string, leaves:any[]}>}
 */
export async function issueVC({
  issuerDID,
  holderDID,
  credentialClaims,
  globalSalt = randomSalt(),
  verificationMethod = `${issuerDID}#falcon-key-1`,
  context = [],
  types = ["IdentityCredential"]
}) {
  if (!issuerDID || !holderDID) throw new Error("issuerDID and holderDID are required.");
  if (!credentialClaims || typeof credentialClaims !== "object") throw new Error("credentialClaims JSON required.");

  // 1) salted leaves
  const leaves = buildSaltedLeavesFromClaimsJSON(credentialClaims);
  const leafHashes = leaves.map(l => l.hash);

  // 2) preRoot & vcRoot
  const { preRoot, vcRoot } = computeRoots(leafHashes, globalSalt);

  // 3) vcID
  const vcID = computeVcID(issuerDID, holderDID, globalSalt);

  // 4) VC (W3C)
  const baseContext = [
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/security/data-integrity/v2"
  ];
  const issuanceDate = isoNow();

  const vc = {
    "@context": [...baseContext, ...context],
    type: ["VerifiableCredential", ...types],
    issuer: issuerDID,
    issuanceDate,
    id: `urn:vc:${vcID}`,
    credentialSubject: {
      id: holderDID,
      // include hashed digests (no raw PII) for privacy
      claimDigests: leaves.map(l => ({ name: l.name, hash: l.hash }))
    },
    _commitments: {
      vcRoot,
      preRoot,
      globalSalt
    }
  };

  // 5) Falcon-512 proof over vcRoot (bytes)
  const { publicKey, secretKey } = await getOrCreateFalconKeys();       // persisted keys
  const signer = await getFalconSigner({ publicKey, secretKey });       // adapter (WASM/native)
  const msg    = Buffer.from(vcRoot, "hex");
  const sig    = await signer.sign(msg);                                // Uint8Array

  vc.proof = {
    type: "DataIntegrityProof",
    cryptosuite: "falcon-512",
    created: issuanceDate,
    proofPurpose: "assertionMethod",
    verificationMethod,
    proofValue: Buffer.from(sig).toString("base64url"),
    verificationTarget: "vcRoot",
    targetHash: vcRoot,
    publicKeyMultibase: exportPublicMultibase(publicKey)
  };

  return { vc, vcRoot, preRoot, vcID, leaves };
}

/* ----------------------------- CLI usage ----------------------------- */
/*
  Usage:
    node vcGenerator.js <claims.json> <issuerDID> <holderDID> [out.json]

  Example:
    node vcGenerator.js vc_data/claims_passport.json did:example:issuer123 did:example:holderABC out_passport_vc.json
*/
if (import.meta.url === `file://${__filename}`) {
  (async () => {
    const [, , claimsPath, issuerDID, holderDID, outPath] = process.argv;
    if (!claimsPath || !issuerDID || !holderDID) {
      console.error("Usage: node vcGenerator.js <claims.json> <issuerDID> <holderDID> [out.json]");
      process.exit(1);
    }
    const absPath = path.isAbsolute(claimsPath) ? claimsPath : path.join(process.cwd(), claimsPath);
    const raw = fs.readFileSync(absPath, "utf8");
    const claims = JSON.parse(raw);

    const { vc } = await issueVC({
      issuerDID,
      holderDID,
      credentialClaims: claims
    });

    const outFile = outPath ?? path.join(process.cwd(),
      `generated_vc_${path.basename(claimsPath).replace(/\.json$/i, "")}.json`);
    fs.writeFileSync(outFile, canonicalJSONStringify(vc));
    console.log(` VC written: ${outFile}`);
  })().catch(e => {
    console.error(" Error:", e);
    process.exit(1);
  });
}
