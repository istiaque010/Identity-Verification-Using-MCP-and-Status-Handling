import fs from "fs";
import { keccak_256 } from "js-sha3";

// Step 1: Read the two verifier files
const mpcCode = fs.readFileSync("./mpcVerifier.js", "utf8");
const vpCode = fs.readFileSync("./vpVerifier.js", "utf8");

// Step 2: Combine the source codes
const combinedCode = mpcCode + vpCode;

// Step 3: Generate SHA3 hash of combined code
const currentHash = keccak_256(combinedCode);

// Step 4: Load previous stored hash (for transparency check)
const previousHashFile = "./previous_hash.txt";
let previousHash = "";

if (fs.existsSync(previousHashFile)) {
  previousHash = fs.readFileSync(previousHashFile, "utf8").trim();
}

// Step 5: Compare hashes for integrity verification
if (previousHash === currentHash) {
  console.log(" Code verified successfully — Transparent verification passed.");
} else {
  console.log(" Code integrity check failed — modification detected.");
  fs.writeFileSync(previousHashFile, currentHash);
  console.log(" Hash updated for future reference.");
}
