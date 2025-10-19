// statusHandler.js
// ---------------------------------------------------------------------------
// Reads the global BitMatrix from an external file and returns
// the VC status (true/false) based on the referenced (row, column) index.
// ---------------------------------------------------------------------------

import fs from "fs";

/**
 * Load BitMatrix from external JSON file
 */
function loadBitMatrix(filePath = "./bitmatrix.json") {
  if (!fs.existsSync(filePath)) {
    throw new Error("BitMatrix file not found. Please ensure it exists.");
  }
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

/**
 * Check the status of a VC given its (row, column) reference
 * @param {number} row - Row index in BitMatrix
 * @param {number} col - Column index in BitMatrix
 * @param {string} filePath - Optional path to BitMatrix file
 * @returns {boolean} true if valid (1), false if revoked (0)
 */
export function getVCStatus(row, col, filePath = "./bitmatrix.json") {
  const data = loadBitMatrix(filePath);
  const matrix = data.matrix || data.bitMatrix; // support both naming conventions

  if (!Array.isArray(matrix) || !Array.isArray(matrix[row])) {
    throw new Error(`Invalid BitMatrix structure at [${row}, ${col}].`);
  }

  const status = matrix[row][col];
  return status === 1; // true if valid, false if revoked
}

/**
 * CLI example:
 * node statusHandler.js 2 5
 */
if (process.argv[1].includes("statusHandler.js")) {
  const [,, row, col] = process.argv;
  if (row === undefined || col === undefined) {
    console.log("Usage: node statusHandler.js <row> <col>");
    process.exit(1);
  }

  try {
    const isValid = getVCStatus(parseInt(row), parseInt(col));
    console.log(
      isValid
        ? `Credential [${row}, ${col}] is VALID`
        : ` Credential [${row}, ${col}] is REVOKED`
    );
  } catch (err) {
    console.error("Error:", err.message);
  }
}
