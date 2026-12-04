/* Minimal reader for scenarios.csv (semicolon-separated, UTF-8, no quoting in the source file). */
import fs from "node:fs";
export const CLS = { "تنفيذ": "X", "إرشاد": "G", "تصعيد": "E" };
export function readScenarios(file) {
  const lines = fs.readFileSync(file, "utf8").replace(/^﻿/, "").split(/\r?\n/).filter((l) => l.trim());
  const [head, ...rows] = lines.map((l) => l.split(";"));
  return rows.map((r) => {
    if (r.length !== head.length) throw new Error("bad row: " + r[0]);
    const [id, category, fault, symptom, path, fix, verify, variant, coverage] = r;
    return { id, category, fault, symptom, path, cls: CLS[path], fixText: fix, verifyText: verify, variant, coverage };
  });
}
