// vpVerifier.js
// Cryptographic verification (VP + AccessToken) -> then MPC consensus over disclosed claim digests.
// Uses holder public key embedded in the VP proof (publicKeyMultibase) or local holder key cache.
// Node 18+.

import fs from "fs";
import crypto from "crypto";
import { getFalconSigner } from "./falcon-node-wasm.js";
import { flattenDisclosedDigests, loadStatusRegistry, mpcVerify } from "./mpcVerifier.js";

/* ----------------------------- utils ----------------------------- */
function sha3hex(buf) {
  return crypto.createHash("sha3-256").update(buf).digest("hex");
}
function concatHex(hexArr) {
  const bufs = hexArr.map(h => Buffer.from(h, "hex"));
  return Buffer.concat(bufs);
}
function now() { return new Date(); }

/* ---------- tiny base58btc decoder (to parse publicKeyMultibase) ---------- */
const B58_ALPH = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = Object.fromEntries([...B58_ALPH].map((c, i) => [c, i]));
function base58btcDecode(str) {
  // str is "z..." (multibase); strip leading 'z'
  const s = str.startsWith("z") ? str.slice(1) : str;
  let x = 0n;
  for (const ch of s) {
    const val = B58_MAP[ch];
    if (val === undefined) throw new Error("Invalid base58btc char");
    x = x * 58n + BigInt(val);
  }
  let hex = x.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  let out = Buffer.from(hex, "hex");
  // restore leading zeros
  let leadingZeros = 0;
  for (const ch of s) { if (ch === "1") leadingZeros++; else break; }
  if (leadingZeros) out = Buffer.concat([Buffer.alloc(leadingZeros), out]);
  return new Uint8Array(out);
}

/* ------------------------ cryptographic checks ------------------------ */

/**
 * Verify the VP signature over vpRoot and the Access Token signature over sv.
 * Also recompute vpRoot and sv to ensure integrity with provided inputs.
 *
 * @param {string} vpPath - path to VP JSON (from vpGenerator.js)
 * @param {string} tokenPath - path to Access Token JSON (from accessToken.js)
 * @param {string} verifierDID - DID of the verifying party (must match token.verifier)
 * @returns {{
 *   ok: boolean, reasons: string[],
 *   holderPublicKey?: Uint8Array,
 *   disclosedFlat?: Array<{vcId:string,name:string,hash:string}>,
 *   sessionSalt?: string,
 *   vpID?: string,
 *   vpRoot?: string
 * }}
 */
export async function verifyCryptography(vpPath, tokenPath, verifierDID) {
  const reasons = [];

  if (!fs.existsSync(vpPath)) throw new Error(`VP file not found: ${vpPath}`);
  if (!fs.existsSync(tokenPath)) throw new Error(`Access token file not found: ${tokenPath}`);

  const vp = JSON.parse(fs.readFileSync(vpPath, "utf8"));
  const tokenWrap = JSON.parse(fs.readFileSync(tokenPath, "utf8"));
  const accessToken = tokenWrap.accessToken || tokenWrap;

  // Extract data from VP
  const holderDID = vp.holder;
  const disclosedBlocks = vp?.presentationSubmission?.disclosedDigests || [];
  const sessionSalt = vp?.presentationSubmission?.sessionSalt;
  const holderPubMb = vp?.proof?.publicKeyMultibase; // optional
  const vpRoot = vp?.proof?.targetHash;
  const vpSigB64u = vp?.proof?.proofValue;

  // Build holder public key for verification
  let holderPublicKey;
  if (holderPubMb) {
    try {
      holderPublicKey = base58btcDecode(holderPubMb);
    } catch {
      reasons.push("Failed to decode holder publicKeyMultibase; will try local key cache if available.");
    }
  }

  // Recompute vpRoot' = SHA3(vcRoots || sessionSalt)
  const vcRoots = (vp.verifiableCredential || []).map(v => v?.commitments?.vcRoot).filter(Boolean);
  if (vcRoots.length === 0) reasons.push("No vcRoots present in VP.");
  const vpRootCalc = sha3hex(Buffer.concat([concatHex(vcRoots), Buffer.from(String(sessionSalt))]));
  if (vpRoot && vpRoot !== vpRootCalc) reasons.push("vpRoot mismatch with commitments/sessionSalt.");

  // vpID' = SHA3(holderDID || sessionSalt)
  const vpID = sha3hex(Buffer.from(String(holderDID) + String(sessionSalt)));

  // Verify VP signature
  if (!holderPublicKey) {
    reasons.push("Missing holder public key; cannot verify VP signature.");
  } else {
    const signerVP = await getFalconSigner({ publicKey: holderPublicKey });
    const sigVP = Buffer.from(vpSigB64u || "", "base64url");
    const okVP = await signerVP.verify(Buffer.from(vpRoot || "", "hex"), sigVP);
    if (!okVP) reasons.push("Invalid VP signature.");
  }

  // Access Token checks
  const { verifier, expires } = accessToken;
  if (verifier !== verifierDID) reasons.push("Verifier DID mismatch in access token.");
  if (now() > new Date(expires)) reasons.push("Access token expired.");

  // Recompute sv' = SHA3(verifierDID || vpID || disclosedHashes || sessionSalt || expires)
  const disclosedFlat = flattenDisclosedDigests(disclosedBlocks);
  const disclosedHashes = disclosedFlat.map(x => x.hash);
  const svCalc = sha3hex(Buffer.from(
    String(verifierDID) + String(vpID) + disclosedHashes.join("") + String(sessionSalt) + String(expires)
  ));

  const svToken = accessToken?.proof?.targetHash;
  if (svToken !== svCalc) reasons.push("Access token targetHash (sv) mismatch.");

  // Verify Access Token signature (holder key)
  if (holderPublicKey) {
    const signerTok = await getFalconSigner({ publicKey: holderPublicKey });
    const sigTok = Buffer.from(accessToken?.proof?.proofValue || "", "base64url");
    const okTok = await signerTok.verify(Buffer.from(svToken || "", "hex"), sigTok);
    if (!okTok) reasons.push("Invalid Access Token signature.");
  }

  return {
    ok: reasons.length === 0,
    reasons,
    holderPublicKey,
    disclosedFlat,
    sessionSalt,
    vpID,
    vpRoot: vpRoot || vpRootCalc
  };
}

/* ------------------------- end-to-end orchestrator ------------------------- */
/**
 * Full verification per your diagram:
 * 1) Cryptographic checks (VP + AccessToken)
 * 2) MPC consensus on disclosed claim digests + status registry
 *
 * @param {Object} p
 * @param {string} p.vpFile
 * @param {string} p.accessTokenFile
 * @param {string} p.verifierDID
 * @param {string} p.statusRegistryFile - JSON file listing revoked digests
 * @param {string[]} p.participants - verifier node IDs/DIDs
 * @returns {Promise<{overall:boolean, cryptoOk:boolean, mpcOk:boolean, cryptoReasons:string[], mpcReport:any}>}
 */
export async function verifyPresentationWithMPC({
  vpFile,
  accessTokenFile,
  verifierDID,
  statusRegistryFile,
  participants = []
}) {
  const cryptoRes = await verifyCryptography(vpFile, accessTokenFile, verifierDID);
  if (!cryptoRes.ok) {
    return {
      overall: false,
      cryptoOk: false,
      mpcOk: false,
      cryptoReasons: cryptoRes.reasons,
      mpcReport: null
    };
  }

  const registry = loadStatusRegistry(statusRegistryFile);
  const mpcReport = await mpcVerify(cryptoRes.disclosedFlat, participants, registry);

  return {
    overall: mpcReport.allValid,
    cryptoOk: true,
    mpcOk: mpcReport.allValid,
    cryptoReasons: [],
    mpcReport
  };
}

/* ---------------------------------- CLI ---------------------------------- */
/*
Usage:
  node vpVerifier.js <verifierDID> <vp_out.json> <access_token.json> <status_registry.json> [participantsCSV]

Example:
  node vpVerifier.js did:example:verifier1 vp_out.json access_token.json status_registry.json "did:verifier:1,did:verifier:2"
*/
if (import.meta.url === `file://${import.meta.url}`) {
  (async () => {
    const args = process.argv.slice(2);
    if (args.length < 4) {
      console.error("Usage: node vpVerifier.js <verifierDID> <vp_out.json> <access_token.json> <status_registry.json> [participantsCSV]");
      process.exit(1);
    }
    const [verifierDID, vpFile, tokenFile, statusFile, participantsCSV] = args;
    const participants = participantsCSV ? participantsCSV.split(",").map(s => s.trim()).filter(Boolean) : [];

    const res = await verifyPresentationWithMPC({
      vpFile, accessTokenFile: tokenFile, verifierDID, statusRegistryFile: statusFile, participants
    });

    console.log("=== Verification Report ===");
    console.log(`Crypto checks: ${res.cryptoOk ? " PASS" : " FAIL"}`);
    if (!res.cryptoOk) console.log("Reasons:", res.cryptoReasons);
    console.log(`MPC consensus: ${res.mpcOk ? " PASS" : " FAIL"}`);
    if (res.mpcReport) {
      console.log("Participants:", res.mpcReport.participants);
      console.log("Counts:", res.mpcReport.counts);
      console.log("Registry Meta:", res.mpcReport.registryMeta);
    }
    console.log(`OVERALL: ${res.overall ? " ACCEPTED" : " REJECTED"}`);
  })().catch(e => {
    console.error(" Error:", e);
    process.exit(1);
  });
}
