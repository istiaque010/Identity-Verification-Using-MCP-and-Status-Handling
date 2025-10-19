// accessToken.js
// Generates an access token bound to verifier, vpID, disclosed claim hashes, and expiration time.
// Cryptographically signed with Falcon-512, using SHA3-256 hashing.

import fs from "fs";
import crypto from "crypto";
import path from "path";
import { fileURLToPath } from "url";
import { getFalconSigner } from "./falcon-node-wasm.js";
import { randomUUID } from "crypto";
import { getOrCreateHolderKeys } from "./vpGenerator.js"; // reuse key logic from holder

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/* --------------------------- utility functions --------------------------- */
function sha3hex(input) {
  return crypto.createHash("sha3-256").update(input).digest("hex");
}
function isoNow() {
  return new Date().toISOString();
}
function addMinutes(dt, mins) {
  return new Date(Date.now() + mins * 60000).toISOString();
}
function canonicalJSONStringify(obj) {
  return JSON.stringify(sortObj(obj));
}
function sortObj(x) {
  if (Array.isArray(x)) return x.map(sortObj);
  if (x && typeof x === "object")
    return Object.fromEntries(Object.keys(x).sort().map(k => [k, sortObj(x[k])]));
  return x;
}

/* --------------------------- main generation logic --------------------------- */

/**
 * Create an access token per Algorithm 3.
 * @param {string} verifierDID
 * @param {string} vpFile - path to vp_output.json
 * @param {number} validityMinutes - token lifetime
 */
async function generateAccessToken(verifierDID, vpFile, validityMinutes = 10) {
  if (!fs.existsSync(vpFile)) throw new Error(`VP file not found: ${vpFile}`);

  const vpData = JSON.parse(fs.readFileSync(vpFile, "utf8"));
  const vpID = vpData?.proof?.targetHash || "unknown_vp";
  const disclosed = vpData?.presentationSubmission?.disclosedDigests || [];
  const disclosedHashes = disclosed.flatMap(v => v.disclosedDigests.map(d => d.hash));
  const sessionSalt = vpData?.presentationSubmission?.sessionSalt || crypto.randomBytes(16).toString("base64url");

  const issued = isoNow();
  const expires = addMinutes(new Date(), validityMinutes);

  // Build session value sv = SHA3(verifierDID || vpID || disclosedHashes || sessionSalt || expires)
  const concatInput = verifierDID + vpID + disclosedHashes.join("") + sessionSalt + expires;
  const sv = sha3hex(concatInput);

  // Sign sv using holder's Falcon-512 key
  const { publicKey, secretKey } = await getOrCreateHolderKeys();
  const signer = await getFalconSigner({ publicKey, secretKey });
  const sig = await signer.sign(Buffer.from(sv, "hex"));

  const accessToken = {
    id: `urn:token:${randomUUID()}`,
    vpID,
    holder: vpData.holder,
    verifier: verifierDID,
    issued,
    expires,
    sessionSalt,
    proof: {
      type: "DataIntegrityProof",
      cryptosuite: "falcon-512",
      created: issued,
      proofPurpose: "authentication",
      proofValue: Buffer.from(sig).toString("base64url"),
      targetHash: sv,
    }
  };

  return accessToken;
}

/* ----------------------------- CLI interface ----------------------------- */
/*
Usage:
  node accessToken.js <verifierDID> <vpFile> <outFile> [validityMinutes]

Example:
  node accessToken.js did:example:verifier1 vp_out.json access_token.json 15
*/
if (import.meta.url === `file://${__filename}`) {
  (async () => {
    const args = process.argv.slice(2);
    if (args.length < 3) {
      console.error("Usage: node accessToken.js <verifierDID> <vpFile> <outFile> [validityMinutes]");
      process.exit(1);
    }

    const [verifierDID, vpFile, outFile, validityStr] = args;
    const validity = validityStr ? parseInt(validityStr) : 10;

    const token = await generateAccessToken(verifierDID, vpFile, validity);
    fs.writeFileSync(outFile, canonicalJSONStringify({ accessToken: token }, null, 2));
    console.log(` Access token written to ${outFile}`);
  })().catch(err => {
    console.error("Error:", err);
    process.exit(1);
  });
}

export { generateAccessToken };
