// Builds the stand-alone verifier: dist/departi-verify.mjs (Node 20+) and dist/departi-verify.html (one offline file,
// script inline), with the nearest esbuild binary. Run: node verifier/build.mjs
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
// The nearest node_modules/.bin/esbuild upward: the monorepo's, or the public verifier repository's own.
const findEsbuild = (dir) => {
  const p = join(dir, 'node_modules', '.bin', 'esbuild')
  if (existsSync(p)) return p
  if (dirname(dir) === dir) throw new Error('esbuild not found: install the dev dependencies first')
  return findEsbuild(dirname(dir))
}
const esbuild = findEsbuild(join(here, '..'))
const out = join(here, 'dist')
mkdirSync(out, { recursive: true })
execFileSync(esbuild, [join(here, 'cli-entry.ts'), '--bundle', '--platform=node', '--format=esm', '--target=node20', `--outfile=${join(out, 'departi-verify.mjs')}`, '--log-level=warning'], { stdio: 'inherit' })
const js = execFileSync(esbuild, [join(here, 'page-entry.ts'), '--bundle', '--platform=browser', '--format=iife', '--target=es2022', '--minify', '--log-level=warning'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
writeFileSync(join(out, 'departi-verify.html'), readFileSync(join(here, 'page.html'), 'utf8').replace('/*SCRIPT*/', () => js.replace(/<\/script/gi, '<\\/script')))
console.log('built dist/departi-verify.mjs and dist/departi-verify.html')
