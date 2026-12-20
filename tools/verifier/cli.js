#!/usr/bin/env node
'use strict';
/**
 * Check evidence records with the independent verifier.
 *
 *   node tools/verifier/cli.js [--policy-dir DIR] [--allow-missing] [--summary] PATH...
 *
 * PATH is an evidence record, a stored scan result that holds one under
 * `evidence_record`, either as .json or .json.gz, or a folder of such files.
 * Each file gives one line of JSON. The exit status is 0 when every record
 * agrees, 1 when any disagrees, 2 when any is refused, and 3 for a usage error.
 * --allow-missing counts a file that holds no record apart instead of refusing it.
 */

const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { verify, DEFAULT_POLICY_DIR } = require('./verifier');

function usage(message) {
  process.stderr.write(`${message}\nusage: cli.js [--policy-dir DIR] [--allow-missing] [--summary] PATH...\n`);
  process.exit(3);
}

function filesOf(target) {
  let stat;
  try {
    stat = fs.statSync(target);
  } catch (err) {
    usage(`no such file or folder: ${target}`);
  }
  if (!stat.isDirectory()) return [target];
  return fs
    .readdirSync(target)
    .filter((name) => name.endsWith('.json') || name.endsWith('.json.gz'))
    .sort()
    .map((name) => path.join(target, name));
}

function read(file) {
  const bytes = fs.readFileSync(file);
  return (file.endsWith('.gz') ? zlib.gunzipSync(bytes) : bytes).toString('utf8');
}

function main(argv) {
  let policyDir = DEFAULT_POLICY_DIR;
  let allowMissing = false;
  let summary = false;
  const targets = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--policy-dir') {
      policyDir = argv[(i += 1)];
      if (!policyDir) usage('--policy-dir needs a folder');
    } else if (arg === '--allow-missing') allowMissing = true;
    else if (arg === '--summary') summary = true;
    else if (arg.startsWith('--')) usage(`unknown option ${arg}`);
    else targets.push(arg);
  }
  if (!targets.length) usage('no record given');

  const counts = { agree: 0, disagree: 0, refused: 0, no_record: 0 };
  for (const file of targets.flatMap(filesOf)) {
    let result;
    let document;
    try {
      document = JSON.parse(read(file));
    } catch (err) {
      result = { result: 'refused', refusal: { code: 'malformed', detail: 'the file is not JSON' } };
    }
    if (!result) {
      const holder = document !== null && typeof document === 'object' && !Array.isArray(document);
      const stored = holder && !('record_kind' in document) && 'evidence_record' in document;
      const record = stored ? document.evidence_record : document;
      if (holder && !('record_kind' in document) && !(stored && record)) {
        result = { result: allowMissing ? 'no_record' : 'refused', refusal: { code: 'no_record', detail: 'the file holds no evidence record' } };
      } else {
        result = verify(record, { policyDir });
      }
    }
    counts[result.result] += 1;
    process.stdout.write(`${JSON.stringify({ file, ...result })}\n`);
  }
  if (summary) process.stdout.write(`${JSON.stringify({ summary: counts })}\n`);
  if (counts.disagree) return 1;
  if (counts.refused) return 2;
  return 0;
}

process.exitCode = main(process.argv.slice(2));
