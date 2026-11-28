import { test } from "node:test";
import assert from "node:assert/strict";
import { loadSamples, sampleInput } from "../scripts/load-samples.mjs";
import { analyzeEmailAsync } from "../analyzer.js";

// Fictional sample emails from samples/samples.json, with their harmless sample files.
// Each must produce exactly its expected score, classification, and category set.

const samples = loadSamples();

test("there are 7 samples with unique ids", () => {
  assert.equal(samples.length, 7);
  assert.equal(new Set(samples.map((s) => s.id)).size, 7);
});

for (const sample of samples) {
  test(`sample ${sample.id}: ${sample.title} -> ${sample.expectedScore} ${sample.expectedClassification}`, async () => {
    const result = await analyzeEmailAsync(sampleInput(sample));
    const categories = result.breakdown.map((item) => item.category);
    assert.deepEqual([...categories].sort(), [...sample.expectedCategories].sort(), "category set");
    assert.equal(result.score, sample.expectedScore, "score");
    assert.equal(result.classification, sample.expectedClassification, "classification");
    assert.deepEqual(result.warnings, [], "no warnings");
  });
}

test("samples use only reserved or fictional domains and documentation IPs", () => {
  const text = JSON.stringify(samples);
  const hosts = [...text.matchAll(/(?:@|https?:\/\/|www\.)([a-z0-9.-]+\.[a-z0-9-]+)/gi)].map((m) =>
    m[1].toLowerCase()
  );
  assert.ok(hosts.length > 0);
  for (const host of hosts) {
    const allowed =
      /\.example$/.test(host) ||
      /^(.*\.)?example\.(com|org)$/.test(host) ||
      /^192\.0\.2\.\d+$/.test(host) ||
      /^203\.0\.113\.\d+$/.test(host);
    assert.ok(allowed, `not a reserved domain or documentation IP: ${host}`);
  }
});

test("sample files are harmless: report.pdf.exe is plain text, sample.pdf is a PDF", () => {
  const [report] = sampleInput({ files: ["report.pdf.exe"] }).files;
  assert.ok(report.bytes.every((b) => b === 0x0a || (b >= 0x20 && b < 0x7f)), "plain ASCII text");
  assert.notEqual(String.fromCharCode(report.bytes[0], report.bytes[1]), "MZ");

  const [pdf] = sampleInput({ files: ["sample.pdf"] }).files;
  assert.equal(new TextDecoder().decode(pdf.bytes.slice(0, 5)), "%PDF-");
});
