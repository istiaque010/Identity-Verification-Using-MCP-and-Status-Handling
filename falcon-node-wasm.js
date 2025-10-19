// falcon-node-wasm.js
// Tiny adapter around a Falcon-512 implementation.
// Replace the TODO section with your chosen Falcon library (WASM/native).
// Interface:
//   getFalconSigner({ publicKey, secretKey }) -> { sign(msg:Uint8Array):Promise<Uint8Array>, verify(msg,sig):Promise<boolean> }

export async function getFalconSigner({ publicKey, secretKey }) {
  if (!(publicKey instanceof Uint8Array) || !(secretKey instanceof Uint8Array)) {
    throw new Error("Falcon signer requires Uint8Array publicKey & secretKey");
  }

  // ------------------- TODO: plug your real Falcon-512 lib here -------------------
  // Example if you use a wasm lib:
  // const falcon = await import("your-falcon-wasm");
  // return {
  //   async sign(msg)  { return falcon.sign512(msg, secretKey); },
  //   async verify(msg, sig) { return falcon.verify512(msg, sig, publicKey); }
  // };

  // ------------------- DEV FALLBACK (NOT FOR PRODUCTION) -------------------
  // This fallback uses Node Ed25519 to let the rest of the pipeline run locally.
  // DO NOT use in production. Replace with real Falcon ASAP.
  const crypto = await import("crypto");
  const keyObjectPriv = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), secretKey]), // PKCS#8 header + raw
    format: "der",
    type: "pkcs8"
  });
  const keyObjectPub = crypto.createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), publicKey]), // SPKI header + raw
    format: "der",
    type: "spki"
  });

  return {
    async sign(msg) {
      // simulate with Ed25519 (for local testing only)
      const sig = crypto.default.sign(null, Buffer.from(msg), keyObjectPriv);
      return new Uint8Array(sig);
    },
    async verify(msg, sig) {
      return crypto.default.verify(null, Buffer.from(msg), keyObjectPub, Buffer.from(sig));
    }
  };
}
