#!/usr/bin/env node
// STATUS: GOLD (Wave-0 regression harness for previewFabricImport / api() contract)
'use strict';

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const web = path.join(repo, 'control', 'web');
const surfacePath = path.join(web, 'fabric-surface.js');
const apiPath = path.join(web, 'api.js');

let failed = false;
const check = (condition, message) => {
  if (!condition) {
    failed = true;
    process.stderr.write(`fabric-import-preview validation failed: ${message}\n`);
  } else {
    process.stdout.write(`PASS ${message}\n`);
  }
};

// This is the actual behavior that was lost: api() only serializes options.json.
// previewFabricImport used to pass options.body, so the preview POST carried no
// JSON payload at all. Capture the real fetch request from the imported module.
const surface = fs.readFileSync(surfacePath, 'utf8');
check(/await\s+previewFabricImport\s*\(\s*bundle\s*\)/.test(surface),
  'fabric-surface.js awaits previewFabricImport(bundle) in the import flow');
check(/pending\s*=\s*preview\s*;/.test(surface),
  'fabric-surface.js retains the preview result for the two-stage apply flow');

const apiSource = fs.readFileSync(apiPath, 'utf8');
check(/export const previewFabricImport = bundle => api\('\/api\/v1\/settings\/import\/preview',\s*\{\s*method: 'POST',\s*json: bundle\s*\}\);/.test(apiSource),
  'api.js previewFabricImport routes the bundle through options.json');

let captured = null;
globalThis.fetch = async (url, init) => {
  captured = { url, init };
  return new Response(JSON.stringify({ token: 'test-preview-token', diff: [] }), {
    status: 200,
    headers: { 'content-type': 'application/json' }
  });
};

const { previewFabricImport } = await import(pathToFileURL(apiPath).href);
const bundle = { schema_version: 1, settings: { l7: { mode: 'block' } } };
const result = await previewFabricImport(bundle);

check(captured !== null, 'api.js performed a fetch');
check(captured?.url === '/api/v1/settings/import/preview', 'preview targets the preview endpoint');
check(captured?.init?.method === 'POST', 'preview uses POST');
check(captured?.init?.headers?.get('Content-Type') === 'application/json', 'preview sets application/json');
check(captured?.init?.body === JSON.stringify(bundle), 'preview JSON body carries the complete bundle');
check(result?.token === 'test-preview-token', 'preview returns the parsed server response');

if (failed) process.exitCode = 1;
else process.stdout.write('fabric-import-preview validation PASS\n');
