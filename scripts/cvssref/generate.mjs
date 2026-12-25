// Command generate writes the CVSS reference data of internal/severity.
//
// It downloads the official FIRST calculators, refuses to run them unless
// their SHA-256 matches the pinned value and evaluates them in an isolated
// node:vm context (no require, no process, no I/O). It has two modes:
//
//   reference <file>  scores a deterministic set of vectors:
//     - CVSS 3.1: every base vector (2,592) and 1,000 seeded random vectors
//       with temporal and environmental metrics;
//     - CVSS 4.0: 2,000 seeded random vectors with threat, environmental
//       and supplemental metrics.
//
//   all40 <file>  every CVSS 4.0 base vector (104,976) and 20,000 more
//     random vectors.
//
// internal/severity/cvss_test.go compares the ports with both files. Run with
// `task cvss:reference`, or:
//
//   node scripts/cvssref/generate.mjs reference internal/severity/testdata/cvss-reference.txt
//   node scripts/cvssref/generate.mjs all40 internal/severity/testdata/cvss-all40.txt
//   gzip -9 -n -f internal/severity/testdata/cvss-all40.txt
//
// The output is deterministic: the same pinned sources and seed give the same
// files. A changed upstream file makes the hash check fail; pin the new hash
// only after reviewing the upstream change.

import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import vm from "node:vm";

const SEED = 20261118;

// FIRST CVSS v4.0 calculator, pinned to a commit (BSD-2-Clause).
const V4_COMMIT = "c5b0d409ae9f57c44264c6ce5f27d89298e1d32a";
const V4_BASE = `https://raw.githubusercontent.com/FIRSTdotorg/cvss-v4-calculator/${V4_COMMIT}/`;

const SOURCES = [
  {
    name: "cvsscalc31.js",
    url: "https://www.first.org/cvss/calculator/cvsscalc31.js",
    sha256: "0f9b9d8000cbc0cc2201170bc9fcbab35a2c728746e52082cb88419db6b545eb",
  },
  {
    name: "v4/cvss_lookup.js",
    url: V4_BASE + "cvss_lookup.js",
    sha256: "d533fe625d95e15b7b488a4bf93dab5f7df16b7e38b0c8ee01281d7b31a8165e",
  },
  {
    name: "v4/max_composed.js",
    url: V4_BASE + "max_composed.js",
    sha256: "be707cc82c17993a04a84e47b1a8aaa1d0d212b56852254659ce77fd7d959f63",
  },
  {
    name: "v4/max_severity.js",
    url: V4_BASE + "max_severity.js",
    sha256: "f838ecb41bfd5114456e7fa7df8a8449ca2735c176867886fa34bd011dee0b24",
  },
  {
    name: "v4/metrics.js",
    url: V4_BASE + "metrics.js",
    sha256: "99ee2643587071bf744cd090c4bb2db58d523ed0276efd809871b00a12985a4c",
  },
  {
    name: "v4/cvss_score.js",
    url: V4_BASE + "cvss_score.js",
    sha256: "453ce6767b5c3939b51d1f21315f2649e47b5abeca674be287e94b524472a1bc",
  },
];

// mulberry32: a small deterministic PRNG, so the set is reproducible.
function prng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

async function load() {
  const context = vm.createContext({});
  for (const s of SOURCES) {
    const res = await fetch(s.url, { redirect: "error" });
    if (!res.ok) {
      throw new Error(`${s.name}: HTTP ${res.status}`);
    }
    const body = Buffer.from(await res.arrayBuffer());
    const sum = createHash("sha256").update(body).digest("hex");
    if (sum !== s.sha256) {
      throw new Error(`${s.name}: SHA-256 ${sum}, pinned ${s.sha256}; review the upstream change before pinning`);
    }
    vm.runInContext(body.toString("utf8"), context, { filename: s.name, timeout: 5000 });
  }
  return context;
}

// CVSS 3.1 metrics in specification order.
const V31_BASE = [
  ["AV", ["N", "A", "L", "P"]],
  ["AC", ["L", "H"]],
  ["PR", ["N", "L", "H"]],
  ["UI", ["N", "R"]],
  ["S", ["U", "C"]],
  ["C", ["H", "L", "N"]],
  ["I", ["H", "L", "N"]],
  ["A", ["H", "L", "N"]],
];
const V31_OPTIONAL = [
  ["E", ["X", "H", "F", "P", "U"]],
  ["RL", ["X", "U", "W", "T", "O"]],
  ["RC", ["X", "C", "R", "U"]],
  ["CR", ["X", "H", "M", "L"]],
  ["IR", ["X", "H", "M", "L"]],
  ["AR", ["X", "H", "M", "L"]],
  ["MAV", ["X", "N", "A", "L", "P"]],
  ["MAC", ["X", "L", "H"]],
  ["MPR", ["X", "N", "L", "H"]],
  ["MUI", ["X", "N", "R"]],
  ["MS", ["X", "U", "C"]],
  ["MC", ["X", "H", "L", "N"]],
  ["MI", ["X", "H", "L", "N"]],
  ["MA", ["X", "H", "L", "N"]],
];

function score31(ctx, vector) {
  const r = ctx.CVSS31.calculateCVSSFromVector(vector);
  if (!r.success) {
    throw new Error(`FIRST 3.1 rejected ${vector}: ${r.errorType}`);
  }
  return `${vector} ${r.baseMetricScore} ${r.temporalMetricScore} ${r.environmentalMetricScore}`;
}

function* allBase31(i = 0, parts = []) {
  if (i === V31_BASE.length) {
    yield "CVSS:3.1/" + parts.join("/");
    return;
  }
  const [m, values] = V31_BASE[i];
  for (const v of values) {
    yield* allBase31(i + 1, [...parts, `${m}:${v}`]);
  }
}

function random31(rand) {
  const pick = (values) => values[Math.floor(rand() * values.length)];
  const parts = V31_BASE.map(([m, values]) => `${m}:${pick(values)}`);
  for (const [m, values] of V31_OPTIONAL) {
    if (rand() < 0.4) {
      parts.push(`${m}:${pick(values)}`);
    }
  }
  return "CVSS:3.1/" + parts.join("/");
}

function score40(ctx, vector) {
  const selected = {};
  for (const [m, values] of Object.entries(ctx.expectedMetricOrder)) {
    selected[m] = values[0] === "X" ? "X" : undefined;
  }
  for (const part of vector.slice("CVSS:4.0/".length).split("/")) {
    const [m, v] = part.split(":");
    selected[m] = v;
  }
  const score = ctx.cvss_score(selected, ctx.cvssLookup_global, ctx.maxSeverity, ctx.macroVector(selected));
  return `${vector} ${score.toFixed(1)}`;
}

function random40(ctx, rand) {
  const pick = (values) => values[Math.floor(rand() * values.length)];
  const parts = [];
  for (const [m, values] of Object.entries(ctx.expectedMetricOrder)) {
    if (values[0] !== "X") {
      parts.push(`${m}:${pick(values)}`);
    } else if (rand() < 0.3) {
      parts.push(`${m}:${pick(values)}`);
    }
  }
  return "CVSS:4.0/" + parts.join("/");
}

function header(lines, title) {
  lines.push(
    `# ${title}, generated by scripts/cvssref/generate.mjs.`,
    "# Do not edit by hand. Scores come from the official FIRST calculators:",
    ...SOURCES.map((s) => `#   ${s.url} sha256=${s.sha256}`),
  );
}

function allBase40(ctx) {
  const base = Object.entries(ctx.expectedMetricOrder).filter(([, values]) => values[0] !== "X");
  const out = [];
  const walk = (i, parts) => {
    if (i === base.length) {
      out.push("CVSS:4.0/" + parts.join("/"));
      return;
    }
    for (const v of base[i][1]) {
      walk(i + 1, [...parts, `${base[i][0]}:${v}`]);
    }
  };
  walk(0, []);
  return out;
}

async function main() {
  const [mode, out] = process.argv.slice(2);
  if (!out || !["reference", "all40"].includes(mode)) {
    throw new Error("usage: node scripts/cvssref/generate.mjs reference|all40 <output file>");
  }
  const ctx = await load();
  if (mode === "all40") {
    const lines = [];
    header(lines, "Every CVSS 4.0 base vector and 20,000 random full vectors");
    for (const v of allBase40(ctx)) {
      lines.push(score40(ctx, v));
    }
    const rand = prng(SEED + 1);
    for (let i = 0; i < 20000; i++) {
      lines.push(score40(ctx, random40(ctx, rand)));
    }
    writeFileSync(out, lines.join("\n") + "\n");
    console.log(`wrote ${lines.length} lines to ${out}`);
    return;
  }
  const rand = prng(SEED);
  const lines = [
    "# CVSS reference vectors, generated by scripts/cvssref/generate.mjs.",
    "# Do not edit by hand. Scores come from the official FIRST calculators:",
    ...SOURCES.map((s) => `#   ${s.url} sha256=${s.sha256}`),
    `# seed=${SEED}`,
    "# Format: 3.1 lines are '<vector> <base> <temporal> <environmental>',",
    "#         4.0 lines are '<vector> <score>'.",
  ];
  for (const v of allBase31()) {
    lines.push(score31(ctx, v));
  }
  for (let i = 0; i < 1000; i++) {
    lines.push(score31(ctx, random31(rand)));
  }
  for (let i = 0; i < 2000; i++) {
    lines.push(score40(ctx, random40(ctx, rand)));
  }
  writeFileSync(out, lines.join("\n") + "\n");
  console.log(`wrote ${lines.length} lines to ${out}`);
}

await main();
