/**
 * departi-verify: checks a Departi signed export or entry-proof file offline (spec §4.6).
 *
 *   node departi-verify.mjs departi-export.json keys.json
 *   node departi-verify.mjs proofs.json keys.json
 *
 * departi-export.json is the file attached to the signed export PDF (or its JSON download): the export signature and
 * ID are checked, then every entry. proofs.json is what my.departi.eu/v1/evidence/proofs answered. keys.json is the
 * published key history, downloaded separately from the anchor bucket (v1/keys.json). Nothing is fetched: everything
 * the check needs is in the two files. Exit 0 when every anchored entry checks, 1 when one does not, 2 on bad input.
 *
 * The RFC 3161 token inside each day record is checked with any RFC 3161 tool (openssl ts -verify), and the
 * OpenTimestamps file with any OpenTimestamps client (ots verify): both are standard formats, and this tool checks
 * that each is over the day's root.
 */
import { readFileSync } from 'node:fs'
import { checkFileText } from '../src/export-file'
import { parseKeysFile } from '../src/verify-export'

const [proofsPath, keysPath] = process.argv.slice(2)
if (!proofsPath || !keysPath) {
  console.error('usage: node departi-verify.mjs departi-export.json|proofs.json keys.json')
  process.exit(2)
}
try {
  const report = await checkFileText(readFileSync(proofsPath, 'utf8'), parseKeysFile(readFileSync(keysPath, 'utf8')))
  for (const l of report.lines) console.log(l)
  process.exit(report.ok ? 0 : 1)
} catch (e) {
  console.error(`departi-verify: ${e instanceof Error ? e.message : String(e)}`)
  process.exit(2)
}
