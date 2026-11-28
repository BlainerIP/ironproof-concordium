// Finds the wallet key file the owner dropped in the project folder. One place, used by every
// script that signs, so two scripts can never disagree on which key they use.

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export function readWalletKey(arg: string, projectDir: string): string {
  let path = arg;
  if (arg === "auto") {
    const named = join(projectDir, "wallet-testnet.json");
    const exports = readdirSync(projectDir).filter((f) => f.endsWith(".export")).sort();
    if (existsSync(named)) path = named;
    else if (exports.length === 1 && exports[0] !== undefined) path = join(projectDir, exports[0]);
    else if (exports.length > 1) throw new Error(`${exports.length} .export files in ${projectDir}: keep only one`);
    else throw new Error(`no key: drop the wallet .export file in ${projectDir}`);
  }
  return readFileSync(path, "utf8");
}
