// Prints an expected-vs-actual markdown table for the fictional sample emails.
// Run with: npm run samples
// Exits with code 1 if any sample doesn't match, so a mismatch is never silent.

import { runSamples } from "./load-samples.mjs";

const cell = (text) => String(text).replace(/\|/g, "\\|");

const runs = await runSamples();
const lines = [
  "| # | Sample | Expected | Actual | Triggered categories | Match |",
  "| --- | --- | --- | --- | --- | :---: |",
];
for (const { sample, result, categories, matches } of runs) {
  lines.push(
    `| ${sample.id} | ${cell(sample.title)} | ${sample.expectedScore} · ${sample.expectedClassification} | ` +
      `${result.score} · ${result.classification} | ${categories.length ? categories.join(", ") : "none"} | ` +
      `${matches ? "✓" : "✗"} |`
  );
}
console.log(lines.join("\n"));

const failed = runs.filter((run) => !run.matches).length;
if (failed > 0) {
  console.error(`\n${failed} sample(s) did not match their expected result.`);
  process.exitCode = 1;
}
