// Loads the fictional sample emails and runs each one through the analyzer.
// Shared by tests/samples.test.js and scripts/samples-table.mjs.
// Sample files are only read as bytes and passed to the analyzer; nothing is executed.

import { readFileSync } from "node:fs";
import { analyzeEmailAsync } from "../analyzer.js";

const SAMPLES_URL = new URL("../samples/samples.json", import.meta.url);
const FILES_URL = new URL("../samples/files/", import.meta.url);

export function loadSamples() {
  return JSON.parse(readFileSync(SAMPLES_URL, "utf8"));
}

// Builds analyzer input: raw files as { name, size, bytes }.
export function sampleInput(sample) {
  const files = sample.files.map((name) => {
    const bytes = new Uint8Array(readFileSync(new URL(name, FILES_URL)));
    return { name, size: bytes.length, bytes };
  });
  const { sender, subject, body, url } = sample;
  return { sender, subject, body, url, files };
}

// Returns { sample, result, categories, matches } for every sample.
export async function runSamples() {
  const runs = [];
  for (const sample of loadSamples()) {
    const result = await analyzeEmailAsync(sampleInput(sample));
    const categories = result.breakdown.map((item) => item.category);
    const sameCategories =
      categories.length === sample.expectedCategories.length &&
      sample.expectedCategories.every((c) => categories.includes(c));
    const matches =
      result.score === sample.expectedScore &&
      result.classification === sample.expectedClassification &&
      sameCategories;
    runs.push({ sample, result, categories, matches });
  }
  return runs;
}
