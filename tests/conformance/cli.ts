/**
 * Conformance CLI — npm run conformance (verify) / UPDATE_GOLDENS=1 (bake).
 * The in-suite gate lives in tests/unit/build/conformance.test.ts.
 */
import { runVectors, bakeGoldens, driftChecks } from './run.js';

const UPDATE = process.env.UPDATE_GOLDENS === '1';

if (UPDATE) {
  await bakeGoldens();
  console.log('goldens baked — REVIEW THE DIFF before committing');
  process.exit(0);
}

let failures = 0;
for (const d of driftChecks()) {
  console.log(`${d.ok ? '✓' : '✗'} ${d.id}${d.detail ? ' — ' + d.detail : ''}`);
  if (!d.ok) failures++;
}
const report = await runVectors();
for (const r of report.results) {
  console.log(`${r.ok ? '✓' : '✗'} vector ${r.id}${r.detail ? ' — ' + r.detail : ''}`);
  if (!r.ok) failures++;
}
console.log(failures === 0 ? `\nconformance: ALL GREEN (${report.results.length} vectors)` : `\nconformance: ${failures} FAILURE(S)`);
process.exit(failures === 0 ? 0 : 1);
