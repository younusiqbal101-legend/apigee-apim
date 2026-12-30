#!/usr/bin/env node
/*
 * F10 API lifecycle & versioning – breaking-change detection between two versions of an OpenAPI contract
 * (API Developer Portal).
 *
 * ONE implementation, used by:
 *   - the portal (services/portal-api loads this file): a new design version is compared with the latest approved
 *     version below it at upload and at submission; a breaking change without a new MAJOR version blocks (VER-001)
 *   - the quality gates (ci/scripts/quality-gates.js, gate "compat"): the contract committed with a proxy
 *     (contracts/<proxy>.json) is compared with the one on the repository's default branch
 *
 * Command
 *   node ci/scripts/oas-diff.js --old <contract.json> --new <contract.json> [--report oas-diff.json]
 *   prints the findings; exit 1 when a BREAKING change comes without a new major version.
 *
 * Versioning policy (SemVer): MAJOR in the base path (/v1, /v2) and a new proxy (-vN) for every major; MINOR and PATCH
 * changes must be backward compatible. Levels of a finding:
 *   BREAKING    an existing consumer can fail           → new MAJOR version
 *   WARNING     may break strict consumers              → reviewer decides; at least MINOR
 *   COMPATIBLE  additive change                         → at least MINOR
 *   INFO        documentation only                      → PATCH
 * Findings hold the rule, the operation and a JSON path – contracts are not secret, but values are never needed.
 * Node 18+, no dependencies.
 */
'use strict';
const fs = require('fs');

const SCHEMA = 'apim-oas-diff v1';
const LEVELS = ['BREAKING', 'WARNING', 'COMPATIBLE', 'INFO'];
const METHODS = ['get', 'put', 'post', 'delete', 'patch', 'head', 'options'];

/** Every rule with its level and meaning (shown in the portal's versioning policy). */
const RULES = {
  OP_REMOVED: { level: 'BREAKING', text: 'Operation removed' },
  OP_ADDED: { level: 'COMPATIBLE', text: 'Operation added' },
  OP_DEPRECATED: { level: 'INFO', text: 'Operation marked deprecated' },
  BASE_PATH_CHANGED: { level: 'BREAKING', text: 'Base path (server URL path) changed' },
  SECURITY_ADDED: { level: 'BREAKING', text: 'Operation now requires authentication' },
  SCOPE_ADDED: { level: 'BREAKING', text: 'Operation requires an additional OAuth scope' },
  SCOPE_REMOVED: { level: 'COMPATIBLE', text: 'Operation requires fewer OAuth scopes' },
  PARAM_REQUIRED_ADDED: { level: 'BREAKING', text: 'New required parameter' },
  PARAM_OPTIONAL_ADDED: { level: 'COMPATIBLE', text: 'New optional parameter' },
  PARAM_REQUIRED_NOW: { level: 'BREAKING', text: 'Parameter became required' },
  PARAM_REMOVED: { level: 'WARNING', text: 'Parameter removed (consumers still sending it may be refused)' },
  BODY_REQUIRED_ADDED: { level: 'BREAKING', text: 'New required request body' },
  BODY_REQUIRED_NOW: { level: 'BREAKING', text: 'Request body became required' },
  BODY_REMOVED: { level: 'WARNING', text: 'Request body removed' },
  MEDIA_REMOVED: { level: 'BREAKING', text: 'Request media type no longer accepted' },
  REQ_FIELD_REQUIRED_ADDED: { level: 'BREAKING', text: 'New required request field' },
  REQ_FIELD_OPTIONAL_ADDED: { level: 'COMPATIBLE', text: 'New optional request field' },
  REQ_FIELD_REQUIRED_NOW: { level: 'BREAKING', text: 'Request field became required' },
  REQ_FIELD_REMOVED: { level: 'WARNING', text: 'Request field removed (consumers still sending it may be refused)' },
  REQ_TYPE_CHANGED: { level: 'BREAKING', text: 'Request type changed' },
  REQ_TYPE_WIDENED: { level: 'COMPATIBLE', text: 'Request type widened (integer → number)' },
  REQ_ENUM_NARROWED: { level: 'BREAKING', text: 'Request enum value removed' },
  REQ_ENUM_WIDENED: { level: 'COMPATIBLE', text: 'Request enum value added' },
  REQ_CONSTRAINT_TIGHTENED: { level: 'BREAKING', text: 'Request constraint tightened (maxLength, minLength, maximum, minimum, maxItems)' },
  REQ_PATTERN_CHANGED: { level: 'WARNING', text: 'Request pattern added or changed' },
  REQ_NULLABLE_REMOVED: { level: 'BREAKING', text: 'Request value no longer nullable' },
  RESP_SUCCESS_REMOVED: { level: 'BREAKING', text: 'Success response removed' },
  RESP_SUCCESS_ADDED: { level: 'WARNING', text: 'New success status code (consumers may expect the old one)' },
  RESP_ERROR_ADDED: { level: 'INFO', text: 'Error response documented' },
  RESP_ERROR_REMOVED: { level: 'INFO', text: 'Error response no longer documented' },
  RESP_ERROR_MODEL: { level: 'WARNING', text: 'Standard error object updated (code, message, reason, APIMsgRefId, timestamp) – a change of the platform for every API' },
  RESP_FIELD_REMOVED: { level: 'BREAKING', text: 'Response field removed' },
  RESP_FIELD_OPTIONAL_NOW: { level: 'BREAKING', text: 'Response field no longer always present' },
  RESP_FIELD_ADDED: { level: 'COMPATIBLE', text: 'Response field added' },
  RESP_TYPE_CHANGED: { level: 'BREAKING', text: 'Response type changed' },
  RESP_ENUM_WIDENED: { level: 'WARNING', text: 'Response enum value added (strict consumers may fail)' },
  RESP_ENUM_NARROWED: { level: 'COMPATIBLE', text: 'Response enum value removed' },
  RESP_NULLABLE_ADDED: { level: 'BREAKING', text: 'Response value may now be null' },
  COMPOSITION_CHANGED: { level: 'WARNING', text: 'oneOf / anyOf alternatives changed' },
  DOCS_CHANGED: { level: 'INFO', text: 'Summary or description changed' },
};

// ------------------------------------------------------------------ schema helpers
function pointer(root, ref) {
  if (typeof ref !== 'string' || !ref.startsWith('#/')) return undefined;
  return ref
    .slice(2)
    .split('/')
    .map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'))
    .reduce((n, k) => (n && typeof n === 'object' ? n[k] : undefined), root);
}

/** Resolves $ref chains and merges allOf (properties, required, type) – returns {schema, refs}. */
function norm(root, s, depth = 0) {
  const refs = [];
  let n = s;
  while (n && typeof n === 'object' && typeof n.$ref === 'string' && refs.length < 20) {
    refs.push(n.$ref);
    n = pointer(root, n.$ref);
  }
  if (!n || typeof n !== 'object') return { schema: {}, refs };
  if (Array.isArray(n.allOf) && depth < 10) {
    const out = { ...n, properties: { ...(n.properties || {}) }, required: [...(n.required || [])] };
    delete out.allOf;
    for (const part of n.allOf) {
      const p = norm(root, part, depth + 1);
      refs.push(...p.refs);
      Object.assign(out.properties, p.schema.properties || {});
      out.required.push(...(p.schema.required || []));
      if (!out.type && p.schema.type) out.type = p.schema.type;
    }
    if (!Object.keys(out.properties).length) delete out.properties;
    return { schema: out, refs };
  }
  return { schema: n, refs };
}

const typeOf = (s) => s.type || (s.properties ? 'object' : s.items ? 'array' : undefined);

/**
 * Compares two schemas. dir = 'request' (what consumers send) or 'response' (what consumers read).
 * Pushes findings {rule, at}; `seen` stops on recursive schemas.
 */
function walkSchema(rootA, rootB, a, b, dir, at, add, seen, depth) {
  if (depth > 15) return;
  const na = norm(rootA, a);
  const nb = norm(rootB, b);
  // `seen` holds the $ref pairs on the current path: a recursive schema is compared once per branch, a component reused
  // in sibling places (billing / shipping address) is compared at each place
  const key = na.refs.length && nb.refs.length ? `${dir}|${na.refs.join(',')}|${nb.refs.join(',')}` : null;
  if (key) {
    if (seen.has(key)) return;
    seen.add(key);
  }
  try {
    compareSchemas(rootA, rootB, na.schema, nb.schema, dir, at, add, seen, depth);
  } finally {
    if (key) seen.delete(key);
  }
}

function compareSchemas(rootA, rootB, A, B, dir, at, add, seen, depth) {
  const req = dir === 'request';
  const ta = typeOf(A);
  const tb = typeOf(B);
  if (ta && tb && ta !== tb) {
    if (req && ta === 'integer' && tb === 'number') add('REQ_TYPE_WIDENED', at);
    else add(req ? 'REQ_TYPE_CHANGED' : 'RESP_TYPE_CHANGED', at, `${ta} → ${tb}`);
    return;
  }
  // nullable
  if (req && A.nullable && !B.nullable) add('REQ_NULLABLE_REMOVED', at);
  if (!req && !A.nullable && B.nullable) add('RESP_NULLABLE_ADDED', at);
  // enum
  if (Array.isArray(A.enum) || Array.isArray(B.enum)) {
    const ea = (A.enum || []).map((v) => JSON.stringify(v));
    const eb = (B.enum || []).map((v) => JSON.stringify(v));
    const removed = Array.isArray(B.enum) ? (Array.isArray(A.enum) ? ea.filter((v) => !eb.includes(v)) : ['*']) : [];
    const added = Array.isArray(A.enum) ? (Array.isArray(B.enum) ? eb.filter((v) => !ea.includes(v)) : ['*']) : [];
    if (removed.length) add(req ? 'REQ_ENUM_NARROWED' : 'RESP_ENUM_NARROWED', at, `${removed.length} value(s)`);
    if (added.length) add(req ? 'REQ_ENUM_WIDENED' : 'RESP_ENUM_WIDENED', at, `${added.length} value(s)`);
  }
  // constraints (only what consumers send)
  if (req) {
    const tighter = (k, lower) => B[k] !== undefined && (A[k] === undefined || (lower ? B[k] < A[k] : B[k] > A[k]));
    const t = [['maxLength', true], ['maximum', true], ['maxItems', true], ['minLength', false], ['minimum', false], ['minItems', false]]
      .filter(([k, lower]) => tighter(k, lower))
      .map(([k]) => k);
    if (t.length) add('REQ_CONSTRAINT_TIGHTENED', at, t.join(', '));
    if (B.pattern && B.pattern !== A.pattern) add('REQ_PATTERN_CHANGED', at);
  }
  // oneOf / anyOf: compared by count only
  for (const k of ['oneOf', 'anyOf'])
    if ((Array.isArray(A[k]) || Array.isArray(B[k])) && (A[k] || []).length !== (B[k] || []).length) add('COMPOSITION_CHANGED', at, k);
  // objects
  const pa = A.properties || {};
  const pb = B.properties || {};
  const ra = new Set(A.required || []);
  const rb = new Set(B.required || []);
  for (const name of Object.keys(pb)) {
    const p = `${at}.${name}`;
    if (!(name in pa)) {
      if (req) add(rb.has(name) ? 'REQ_FIELD_REQUIRED_ADDED' : 'REQ_FIELD_OPTIONAL_ADDED', p);
      else add('RESP_FIELD_ADDED', p);
      continue;
    }
    if (req && rb.has(name) && !ra.has(name)) add('REQ_FIELD_REQUIRED_NOW', p);
    if (!req && ra.has(name) && !rb.has(name)) add('RESP_FIELD_OPTIONAL_NOW', p);
    walkSchema(rootA, rootB, pa[name], pb[name], dir, p, add, seen, depth + 1);
  }
  for (const name of Object.keys(pa)) if (!(name in pb)) add(req ? 'REQ_FIELD_REMOVED' : 'RESP_FIELD_REMOVED', `${at}.${name}`);
  // arrays
  if (A.items || B.items) walkSchema(rootA, rootB, A.items || {}, B.items || {}, dir, `${at}[]`, add, seen, depth + 1);
}

/**
 * The error object used until library 1.1.0 replaced by the current one. The gateway changed it for every API at once, so an
 * API does not need a new major version for it. Any other change of an error response is compared as usual.
 */
const OLD_ERROR = ['code', 'message', 'correlationId'];
const NEW_ERROR = ['code', 'message', 'reason', 'APIMsgRefId', 'timestamp'];
function isErrorModelUpdate(a, b) {
  const pa = Object.keys(a.properties || {});
  const pb = Object.keys(b.properties || {});
  return OLD_ERROR.every((k) => pa.includes(k)) && pa.every((k) => OLD_ERROR.includes(k) || k === 'details') && pb.length === NEW_ERROR.length && NEW_ERROR.every((k) => pb.includes(k));
}

// ------------------------------------------------------------------ operations
const templ = (p) => p.replace(/\{[^}]+\}/g, '{}');

function operations(doc) {
  const out = new Map();
  for (const [p, item] of Object.entries((doc && doc.paths) || {})) {
    if (!item || typeof item !== 'object') continue;
    for (const m of METHODS) if (item[m]) out.set(`${m.toUpperCase()} ${templ(p)}`, { method: m.toUpperCase(), path: p, op: item[m], shared: item.parameters || [] });
  }
  return out;
}

function params(doc, o) {
  const map = new Map();
  const pathOnes = [];
  for (const raw of [...o.shared, ...(o.op.parameters || [])]) {
    const p = norm(doc, raw).schema;
    if (!p || !p.name || !p.in) continue;
    if (p.in === 'path') {
      pathOnes.push(p);
      continue;
    }
    map.set(`${p.in}:${p.in === 'header' ? String(p.name).toLowerCase() : p.name}`, p);
  }
  return { map, pathOnes };
}

const jsonMedia = (content) => {
  const keys = Object.keys(content || {});
  const k = keys.find((x) => /json/i.test(x)) || keys[0];
  return k ? { key: k, schema: (content[k] || {}).schema } : null;
};

function scopesOf(doc, op) {
  const reqs = op.security !== undefined ? op.security : doc.security;
  if (!Array.isArray(reqs) || !reqs.length) return null;
  if (reqs.some((r) => r && !Object.keys(r).length)) return null; // {} = anonymous allowed
  return new Set(reqs.flatMap((r) => Object.values(r || {}).flat()));
}

function basePath(doc) {
  const url = ((doc && doc.servers) || [])[0] && doc.servers[0].url;
  if (!url) return null;
  try {
    return new URL(url, 'https://x').pathname.replace(/\/+$/, '');
  } catch (e) {
    return null;
  }
}

/** Findings between an older and a newer contract (parsed JSON). */
function diff(older, newer) {
  const findings = [];
  const add = (operation) => (rule, at, detail) => findings.push({ rule, level: RULES[rule].level, operation, at: at || '', detail: detail || null });

  const ba = basePath(older);
  const bb = basePath(newer);
  if (ba !== null && bb !== null && ba !== bb) add('')('BASE_PATH_CHANGED', 'servers[0].url', `${ba} → ${bb}`);

  const A = operations(older);
  const B = operations(newer);
  for (const [k, o] of A) if (!B.has(k)) add(`${o.method} ${o.path}`)('OP_REMOVED');
  for (const [k, o] of B) if (!A.has(k)) add(`${o.method} ${o.path}`)('OP_ADDED');

  for (const [k, nb] of B) {
    const na = A.get(k);
    if (!na) continue;
    const f = add(`${nb.method} ${nb.path}`);
    const seen = new Set();
    // security
    const sa = scopesOf(older, na.op);
    const sb = scopesOf(newer, nb.op);
    if (!sa && sb) f('SECURITY_ADDED');
    else if (sa && sb) {
      const more = [...sb].filter((s) => !sa.has(s));
      const less = [...sa].filter((s) => !sb.has(s));
      if (more.length) f('SCOPE_ADDED', 'security', more.join(' '));
      if (less.length) f('SCOPE_REMOVED', 'security', less.join(' '));
    }
    // parameters
    const pa = params(older, na);
    const pb = params(newer, nb);
    for (const [key, p] of pb.map) {
      const at = key.replace(':', ' ');
      const old = pa.map.get(key);
      if (!old) f(p.required ? 'PARAM_REQUIRED_ADDED' : 'PARAM_OPTIONAL_ADDED', at);
      else {
        if (p.required && !old.required) f('PARAM_REQUIRED_NOW', at);
        walkSchema(older, newer, old.schema || {}, p.schema || {}, 'request', at, f, seen, 0);
      }
    }
    for (const key of pa.map.keys()) if (!pb.map.has(key)) f('PARAM_REMOVED', key.replace(':', ' '));
    pb.pathOnes.forEach((p, i) => {
      const old = pa.pathOnes[i];
      if (old) walkSchema(older, newer, old.schema || {}, p.schema || {}, 'request', `path ${p.name}`, f, seen, 0);
    });
    // request body
    const bodyA = na.op.requestBody ? norm(older, na.op.requestBody).schema : null;
    const bodyB = nb.op.requestBody ? norm(newer, nb.op.requestBody).schema : null;
    if (!bodyA && bodyB && bodyB.required) f('BODY_REQUIRED_ADDED', 'requestBody');
    else if (bodyA && !bodyB) f('BODY_REMOVED', 'requestBody');
    else if (bodyA && bodyB) {
      if (bodyB.required && !bodyA.required) f('BODY_REQUIRED_NOW', 'requestBody');
      for (const media of Object.keys(bodyA.content || {})) if (!(bodyB.content || {})[media]) f('MEDIA_REMOVED', 'requestBody', media);
      const ma = jsonMedia(bodyA.content);
      const mb = jsonMedia(bodyB.content);
      if (ma && mb) walkSchema(older, newer, ma.schema || {}, mb.schema || {}, 'request', '$', f, seen, 0);
    }
    // responses
    const ra = na.op.responses || {};
    const rb = nb.op.responses || {};
    const ok = (c) => /^2/.test(c);
    let errorModel = false;
    for (const c of Object.keys(ra)) if (!(c in rb)) f(ok(c) ? 'RESP_SUCCESS_REMOVED' : 'RESP_ERROR_REMOVED', `responses.${c}`);
    for (const c of Object.keys(rb)) if (!(c in ra)) f(ok(c) ? 'RESP_SUCCESS_ADDED' : 'RESP_ERROR_ADDED', `responses.${c}`);
    for (const c of Object.keys(rb)) {
      if (!(c in ra)) continue;
      const xa = jsonMedia(norm(older, ra[c]).schema.content);
      const xb = jsonMedia(norm(newer, rb[c]).schema.content);
      if (!ok(c) && xa && xb && isErrorModelUpdate(norm(older, xa.schema || {}).schema, norm(newer, xb.schema || {}).schema)) {
        if (!errorModel) f('RESP_ERROR_MODEL', 'error responses');
        errorModel = true;
        continue;
      }
      if (xa && xb) walkSchema(older, newer, xa.schema || {}, xb.schema || {}, 'response', `responses.${c} $`, f, seen, 0);
    }
    if (!na.op.deprecated && nb.op.deprecated) f('OP_DEPRECATED');
    if ((na.op.summary || '') !== (nb.op.summary || '') || (na.op.description || '') !== (nb.op.description || '')) f('DOCS_CHANGED');
  }
  return findings;
}

// ------------------------------------------------------------------ versions
function parseVersion(v) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(String(v == null ? '' : v).trim());
  return m ? { major: +m[1], minor: +m[2], patch: +m[3] } : null;
}

/** major | minor | patch | none (same) | lower | unknown */
function bumpOf(oldVersion, newVersion) {
  const a = parseVersion(oldVersion);
  const b = parseVersion(newVersion);
  if (!a || !b) return 'unknown';
  if (b.major !== a.major) return b.major > a.major ? 'major' : 'lower';
  if (b.minor !== a.minor) return b.minor > a.minor ? 'minor' : 'lower';
  if (b.patch !== a.patch) return b.patch > a.patch ? 'patch' : 'lower';
  return 'none';
}

/** The smallest version step the findings allow: major | minor | patch | none. */
function requiredBump(findings) {
  if (findings.some((f) => f.level === 'BREAKING')) return 'major';
  if (findings.some((f) => f.level === 'WARNING' || f.level === 'COMPATIBLE')) return 'minor';
  if (findings.length) return 'patch';
  return 'none';
}

const RANK = { none: 0, patch: 1, minor: 2, major: 3 };

/**
 * Versioning policy check of a new version against its baseline.
 * VER-001 (error): breaking changes need a new MAJOR version.
 * VER-002 (warn):  additive or possibly breaking changes need at least a new MINOR version.
 * VER-003 (error): the new version must be higher than the baseline.
 */
function checkVersion(oldVersion, newVersion, findings) {
  const required = requiredBump(findings);
  const actual = bumpOf(oldVersion, newVersion);
  const problems = [];
  const breaking = findings.filter((f) => f.level === 'BREAKING');
  if (actual === 'lower' || actual === 'none')
    problems.push({ rule: 'VER-003', severity: 'error', message: `Version ${newVersion} must be higher than ${oldVersion}` });
  else if (required === 'major' && actual !== 'major' && actual !== 'unknown')
    problems.push({
      rule: 'VER-001',
      severity: 'error',
      message: `${breaking.length} breaking change(s) since ${oldVersion} (${[...new Set(breaking.map((f) => f.rule))].slice(0, 5).join(', ')}) – keep the contract compatible or create a new major version (${(parseVersion(oldVersion) || { major: 0 }).major + 1}.0.0, base path /v${(parseVersion(oldVersion) || { major: 0 }).major + 1})`,
    });
  else if (RANK[required] >= RANK.minor && actual === 'patch')
    problems.push({ rule: 'VER-002', severity: 'warn', message: `Additive changes since ${oldVersion} – use a new minor version, not a patch` });
  return { requiredBump: required, actualBump: actual, ok: !problems.some((p) => p.severity === 'error'), problems };
}

function summarize(findings) {
  const out = { BREAKING: 0, WARNING: 0, COMPATIBLE: 0, INFO: 0 };
  for (const f of findings) out[f.level] += 1;
  return out;
}

/** Everything in one call: findings, counts and the version check. */
function compare(older, newer, oldVersion, newVersion) {
  const findings = diff(older, newer);
  const ov = oldVersion || (older && older.info && older.info.version);
  const nv = newVersion || (newer && newer.info && newer.info.version);
  return { schema: SCHEMA, oldVersion: ov, newVersion: nv, findings, counts: summarize(findings), ...checkVersion(ov, nv, findings) };
}

// ------------------------------------------------------------------ CLI
function arg(argv, name, dflt) {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : dflt;
}

function main(argv) {
  const o = arg(argv, 'old');
  const n = arg(argv, 'new');
  if (!o || !n) throw new Error('usage: oas-diff.js --old <contract.json> --new <contract.json> [--report oas-diff.json]');
  const r = compare(JSON.parse(fs.readFileSync(o, 'utf8')), JSON.parse(fs.readFileSync(n, 'utf8')));
  for (const f of r.findings) process.stdout.write(`${f.level.padEnd(10)} ${f.rule.padEnd(26)} ${f.operation || '-'} ${f.at}${f.detail ? ` (${f.detail})` : ''}\n`);
  process.stdout.write(`${r.oldVersion} → ${r.newVersion}: required ${r.requiredBump}, actual ${r.actualBump}\n`);
  for (const p of r.problems) process.stdout.write(`${p.severity.toUpperCase()} ${p.rule} ${p.message}\n`);
  const report = arg(argv, 'report');
  if (report) fs.writeFileSync(report, JSON.stringify(r, null, 2));
  return r.ok ? 0 : 1;
}

module.exports = { SCHEMA, LEVELS, RULES, diff, compare, checkVersion, requiredBump, bumpOf, parseVersion, summarize };

if (require.main === module) {
  try {
    process.exit(main(process.argv.slice(2)));
  } catch (e) {
    process.stderr.write(`oas-diff: ${e.message}\n`);
    process.exit(2);
  }
}
