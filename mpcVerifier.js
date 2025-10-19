// mpcVerifier.js
// MPC-style verifier: each node independently validates disclosed digests against a status registry,
// then we aggregate (logical AND) for consensus. No raw PII is ever processed here.

import fs from "fs";

/**
 * Load a simple status registry that lists revoked claim digests (hashes).
 * Example file format (status_registry.json):
 * {
 *   "revokedHashes": ["<sha3-hex>", "..."],
 *   "meta": { "source": "anchored-registry-or-cache", "updatedAt": "2025-10-01T00:00:00Z" }
 * }
 */
export function loadStatusRegistry(registryPath) {
  const raw = fs.readFileSync(registryPath, "utf8");
  const json = JSON.parse(raw);
  const revoked = new Set(json.revokedHashes || []);
  return { revoked, meta: json.meta || {} };
}

/**
 * MPC local check per participant (simulated):
 * Returns true if all disclosed digest hashes are NOT revoked.
 * @param {Array<{name:string, hash:string}>} disclosedList
 * @param {Set<string>} revokedSet
 */
function localCheck(disclosedList, revokedSet) {
  for (const { hash } of disclosedList) {
    if (revokedSet.has(hash)) return false;
  }
  return true;
}

/**
 * Flatten disclosed digests array from VP to a single list:
 * vp.presentationSubmission.disclosedDigests = [{ vcId, disclosedDigests:[{name,hash}, ...] }, ...]
 */
export function flattenDisclosedDigests(disclosedDigestBlocks) {
  const out = [];
  for (const block of disclosedDigestBlocks || []) {
    for (const d of block.disclosedDigests || []) {
      out.push({ vcId: block.vcId, name: d.name, hash: d.hash });
    }
  }
  return out;
}

/**
 * MPC Verification (simulated consensus):
 * - Each participant runs localCheck (true/false)
 * - Final result is AND over all participants
 *
 * @param {Array<{name:string, hash:string}>} flatDisclosed - flattened disclosed digests
 * @param {string[]} participants - verifier node identifiers/DIDs
 * @param {{revoked:Set<string>, meta:any}} registry
 * @returns {{
 *   participants: Array<{id:string, ok:boolean}>,
 *   allValid: boolean,
 *   counts: { ok: number, fail: number },
 *   registryMeta: any,
 *   timestamp: string
 * }}
 */
export async function mpcVerify(flatDisclosed, participants, registry) {
  const results = [];
  for (const id of participants) {
    // In real MPC each node would engage in a protocol; here it's a deterministic local check.
    const ok = localCheck(flatDisclosed, registry.revoked);
    results.push({ id, ok });
  }

  const allValid = results.every(r => r.ok === true);
  const summary = {
    participants: results,
    allValid,
    counts: {
      ok: results.filter(r => r.ok).length,
      fail: results.filter(r => !r.ok).length
    },
    registryMeta: registry.meta,
    timestamp: new Date().toISOString()
  };

  return summary;
}
