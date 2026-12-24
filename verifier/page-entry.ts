/** The offline page's script: two file inputs, the same check as the CLI, the same report. Nothing is fetched. */
import { parseKeysFile, parseProofFile, reportLines, verifyProofFile } from '../src/verify-export'

const $ = (id: string) => document.getElementById(id) as HTMLInputElement
const read = (input: HTMLInputElement) => {
  const f = input.files?.[0]
  if (!f) throw new Error(`choose the ${input.id === 'proofs' ? 'proof' : 'key history'} file`)
  return f.text()
}
$('check').addEventListener('click', () => {
  const out = document.getElementById('out') as HTMLElement
  out.textContent = 'Checking…'
  void (async () => {
    try {
      const report = await verifyProofFile(parseProofFile(await read($('proofs'))), parseKeysFile(await read($('keys'))))
      out.textContent = reportLines(report).join('\n')
      out.className = report.ok ? 'ok' : 'fail'
    } catch (e) {
      out.textContent = e instanceof Error ? e.message : String(e)
      out.className = 'fail'
    }
  })()
})
