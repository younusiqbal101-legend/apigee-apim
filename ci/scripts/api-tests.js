#!/usr/bin/env node
/*
 * F9 API testing & quality – generated contract tests (API Developer Portal).
 *
 * ONE implementation, used by:
 *   - the portal (services/portal-api loads this file): generates the test suite of an API from its approved OpenAPI
 *     contract and commits it as tests/api/<proxy>.json; reads the test record lines back
 *   - every deploying proxy pipeline (ci/Jenkinsfile.proxy, ci/Jenkinsfile.promote, ci/Jenkinsfile.release-prod):
 *     runs the suite against the environment just deployed and validates every answer against the contract
 *
 * Command
 *   node ci/scripts/api-tests.js run --suite tests/api/<proxy>.json --env <apigee env> [--rev <revision>]
 *        [--base-url https://host] [--hosts ci/test-hosts.json] [--org <org> --token-file .token]
 *        [--profile full|smoke|traffic] [--settings ci/quality-gates.json] [--report api-tests-report.json] [--record .test-record]
 *   Host: --base-url, else ci/test-hosts.json {"<env>": "api-uat.example.com"}, else the first hostname of the Apigee
 *   environment group the environment is attached to (needs --org and --token-file).
 *   Test credentials (optional): environment variable APIM_TEST_CREDENTIALS, a JSON object
 *     {"apiKey": "…"} | {"bearer": "…"} | {"clientId": "…", "clientSecret": "…", "tokenUrl": "https://…", "scope": "…"}
 *     with an optional "limited": {…same keys…} (a credential WITHOUT the operation scopes, for the 403 tests);
 *     APIM_TEST_CERT_FILE / APIM_TEST_KEY_FILE for mTLS. Tests that need a credential are SKIPPED without one.
 *   Exit 1 only when a test FAILED and the apiTests gate (ci/quality-gates.json) is "block".
 *
 * Suite = positive tests from the contract's examples and negative tests:
 *   missing auth → 401 · wrong scope → 403 · unknown id → 404 · invalid body → 400 · over-long string → 400 ·
 *   oversized payload → 413 · rate limit → 429 (profile "traffic" only)
 * Contract checks: every success is validated against the documented response schema; every 4xx / 5xx against the
 * standard error model of this file (code, message, reason, APIMsgRefId, timestamp – error framework), also when the suite
 * or the contract was written before the error object changed.
 *
 * Results, reports and records hold test ids, status codes and violation paths / rules – NEVER a response body, a
 * field value or a credential. Node 18+, no dependencies.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const SCHEMA = 'apim-tests v1';
const KINDS = {
  POSITIVE: { category: 'FUNCTIONAL', label: 'positive (documented example)' },
  AUTH_MISSING: { category: 'SECURITY', label: 'missing auth → 401' },
  SCOPE_WRONG: { category: 'SECURITY', label: 'wrong scope → 403' },
  NOT_FOUND: { category: 'FUNCTIONAL', label: 'unknown id → 404' },
  BODY_INVALID: { category: 'VALIDATION', label: 'invalid body → 400' },
  STRING_TOO_LONG: { category: 'VALIDATION', label: 'over-long string → 400' },
  PAYLOAD_TOO_LARGE: { category: 'VALIDATION', label: 'oversized payload → 413' },
  RATE_LIMIT: { category: 'TRAFFIC', label: 'rate limit → 429' },
};
const CATEGORIES = ['FUNCTIONAL', 'CONTRACT', 'SECURITY', 'VALIDATION', 'TRAFFIC'];
const PROFILES = {
  /* non-production: everything except the rate-limit test */
  full: (t) => t.kind !== 'RATE_LIMIT',
  /* production: read-only positives and the checks the proxy answers itself (no data is created) */
  smoke: (t) => (t.kind === 'POSITIVE' && t.method === 'GET') || t.kind === 'AUTH_MISSING',
  /* perf / uat: everything, including hammering one operation until 429 */
  traffic: () => true,
};
const METHODS = ['get', 'post', 'put', 'patch', 'delete'];
const ERROR_MODEL = {
  type: 'object',
  required: ['code', 'message', 'reason', 'APIMsgRefId', 'timestamp'],
  properties: { code: { type: 'string' }, message: { type: 'string' }, reason: { type: 'string' }, APIMsgRefId: { type: 'string' }, timestamp: { type: 'string', format: 'date-time' } },
  additionalProperties: false,
};
const UNKNOWN_UUID = 'ffffffff-ffff-4fff-bfff-ffffffffffff';

// ------------------------------------------------------------------------------------------------ schema helpers
function resolveRef(root, ref) {
  if (typeof ref !== 'string' || !ref.startsWith('#/')) return undefined;
  return ref
    .slice(2)
    .split('/')
    .map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'))
    .reduce((n, k) => (n && typeof n === 'object' ? n[k] : undefined), root);
}
function deref(root, node, depth = 0) {
  let n = node;
  while (n && typeof n === 'object' && typeof n.$ref === 'string' && depth < 20) {
    n = resolveRef(root, n.$ref);
    depth++;
  }
  return n;
}
/** Merged view of allOf (properties, required) – enough to build examples and find fields. */
function flat(root, schema, depth = 0) {
  const s = deref(root, schema);
  if (!s || typeof s !== 'object' || depth > 10) return s || {};
  if (!Array.isArray(s.allOf)) return s;
  const out = { ...s, properties: { ...(s.properties || {}) }, required: [...(s.required || [])] };
  delete out.allOf;
  for (const part of s.allOf) {
    const p = flat(root, part, depth + 1);
    if (!p) continue;
    if (p.type && !out.type) out.type = p.type;
    Object.assign(out.properties, p.properties || {});
    out.required.push(...(p.required || []));
  }
  return out;
}

/** An example value for a schema: its example, default, first enum value or a value built from the type. */
function exampleOf(root, schema, depth = 0) {
  const s = flat(root, schema);
  if (!s || depth > 8) return null;
  if (s.example !== undefined) return s.example;
  if (s.default !== undefined) return s.default;
  if (Array.isArray(s.enum) && s.enum.length) return s.enum[0];
  if (Array.isArray(s.oneOf) && s.oneOf.length) return exampleOf(root, s.oneOf[0], depth + 1);
  if (Array.isArray(s.anyOf) && s.anyOf.length) return exampleOf(root, s.anyOf[0], depth + 1);
  const type = s.type || (s.properties ? 'object' : undefined);
  switch (type) {
    case 'object': {
      const out = {};
      for (const k of s.required || []) if (s.properties && s.properties[k]) out[k] = exampleOf(root, s.properties[k], depth + 1);
      return out;
    }
    case 'array': {
      const n = Math.max(1, s.minItems || 0);
      return Array.from({ length: n }, () => exampleOf(root, s.items || {}, depth + 1));
    }
    case 'integer':
    case 'number':
      return s.minimum !== undefined ? s.minimum + (s.exclusiveMinimum ? 1 : 0) : 1;
    case 'boolean':
      return true;
    case 'string': {
      if (s.format === 'date-time') return '2026-01-01T00:00:00Z';
      if (s.format === 'date') return '2026-01-01';
      if (s.format === 'uuid') return '3fa85f64-5717-4562-b3fc-2c963f66afa6';
      if (s.format === 'email') return 'test@example.com';
      if (s.format === 'uri') return 'https://example.com';
      const min = s.minLength || 0;
      return 'x'.repeat(Math.max(min, 3)).slice(0, s.maxLength || 64);
    }
    default:
      return null;
  }
}
const mediaJson = (content) => {
  if (!content || typeof content !== 'object') return null;
  const key = Object.keys(content).find((k) => /^application\/(.+\+)?json/i.test(k));
  return key ? content[key] : null;
};
function mediaExample(root, media) {
  if (!media) return { value: undefined, explicit: false };
  if (media.example !== undefined) return { value: media.example, explicit: true };
  if (media.examples && typeof media.examples === 'object') {
    const first = deref(root, Object.values(media.examples)[0]);
    if (first && first.value !== undefined) return { value: first.value, explicit: true };
  }
  const s = flat(root, media.schema);
  if (s && s.example !== undefined) return { value: s.example, explicit: true };
  return { value: media.schema ? exampleOf(root, media.schema) : undefined, explicit: false };
}
function paramExample(root, p) {
  if (p.example !== undefined) return { value: p.example, explicit: true };
  if (p.examples && typeof p.examples === 'object') {
    const first = deref(root, Object.values(p.examples)[0]);
    if (first && first.value !== undefined) return { value: first.value, explicit: true };
  }
  const s = flat(root, p.schema);
  if (s && (s.example !== undefined || s.default !== undefined || (Array.isArray(s.enum) && s.enum.length))) return { value: exampleOf(root, s), explicit: true };
  return { value: exampleOf(root, s || { type: 'string' }), explicit: false };
}
function matchesPattern(value, s) {
  if (!s) return true;
  const str = String(value);
  if (s.maxLength !== undefined && str.length > s.maxLength) return false;
  if (s.minLength !== undefined && str.length < s.minLength) return false;
  if (s.pattern) {
    try {
      if (!new RegExp(s.pattern).test(str)) return false;
    } catch (e) {
      return false;
    }
  }
  return true;
}
/** A value of the parameter's shape that should not exist (for the 404 test), or null when none can be built. */
function unknownValue(root, p, example) {
  const s = flat(root, p.schema) || {};
  if (s.type === 'integer' || s.type === 'number') {
    const max = s.maximum !== undefined ? s.maximum : 2147483647;
    return max - 1 > (s.minimum !== undefined ? s.minimum : 0) ? max - 1 : null;
  }
  if (s.format === 'uuid') return UNKNOWN_UUID;
  if (Array.isArray(s.enum)) return null;
  const base = example !== undefined && example !== null ? String(example) : 'apimtestunknown0';
  const candidates = [base.replace(/[0-9]/g, '9'), base.replace(/[a-z]/g, 'z').replace(/[0-9]/g, '9'), 'apimtestunknown0', base + 'zz9'];
  for (const c of candidates) if (c !== String(example) && matchesPattern(c, s)) return c;
  return null;
}

// ------------------------------------------------------------------------------------------------ contract validation
/**
 * Validates a value against an OpenAPI 3.0 schema. Returns violations as {path, rule} – never the value itself.
 * Supported: $ref, allOf / oneOf / anyOf, nullable, type, enum, required, properties, additionalProperties, items,
 * min/maxItems, min/maxLength, pattern, minimum / maximum (with exclusive*), format date-time / date / uuid / email.
 */
function validateSchema(schema, value, root, at = '$', depth = 0) {
  const out = [];
  const s = deref(root, schema);
  if (!s || typeof s !== 'object' || depth > 40) return out;
  if (value === null) {
    if (s.nullable || s.type === undefined) return out;
    return [{ path: at, rule: 'nullable' }];
  }
  if (Array.isArray(s.allOf)) for (const part of s.allOf) out.push(...validateSchema(part, value, root, at, depth + 1));
  if (Array.isArray(s.oneOf)) {
    const ok = s.oneOf.filter((part) => validateSchema(part, value, root, at, depth + 1).length === 0).length;
    if (ok !== 1) out.push({ path: at, rule: 'oneOf' });
  }
  if (Array.isArray(s.anyOf) && !s.anyOf.some((part) => validateSchema(part, value, root, at, depth + 1).length === 0)) out.push({ path: at, rule: 'anyOf' });
  const type = s.type;
  const actual = Array.isArray(value) ? 'array' : typeof value;
  if (type) {
    const ok =
      (type === 'integer' && typeof value === 'number' && Number.isInteger(value)) ||
      (type === 'number' && typeof value === 'number') ||
      (type === 'array' && Array.isArray(value)) ||
      (type === 'object' && actual === 'object') ||
      (type === actual && type !== 'object');
    if (!ok) return [...out, { path: at, rule: `type:${type}` }];
  }
  if (Array.isArray(s.enum) && !s.enum.some((e) => JSON.stringify(e) === JSON.stringify(value))) out.push({ path: at, rule: 'enum' });
  if (typeof value === 'string') {
    if (s.maxLength !== undefined && value.length > s.maxLength) out.push({ path: at, rule: 'maxLength' });
    if (s.minLength !== undefined && value.length < s.minLength) out.push({ path: at, rule: 'minLength' });
    if (s.pattern) {
      try {
        if (!new RegExp(s.pattern).test(value)) out.push({ path: at, rule: 'pattern' });
      } catch (e) {
        /* an invalid pattern is a spec problem, not an answer problem */
      }
    }
    const fmt = { 'date-time': /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/, date: /^\d{4}-\d{2}-\d{2}$/, uuid: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, email: /^[^@\s]+@[^@\s]+$/ }[s.format];
    if (fmt && !fmt.test(value)) out.push({ path: at, rule: `format:${s.format}` });
  }
  if (typeof value === 'number') {
    if (s.minimum !== undefined && (s.exclusiveMinimum ? value <= s.minimum : value < s.minimum)) out.push({ path: at, rule: 'minimum' });
    if (s.maximum !== undefined && (s.exclusiveMaximum ? value >= s.maximum : value > s.maximum)) out.push({ path: at, rule: 'maximum' });
  }
  if (Array.isArray(value)) {
    if (s.minItems !== undefined && value.length < s.minItems) out.push({ path: at, rule: 'minItems' });
    if (s.maxItems !== undefined && value.length > s.maxItems) out.push({ path: at, rule: 'maxItems' });
    if (s.items) value.slice(0, 200).forEach((v, i) => out.push(...validateSchema(s.items, v, root, `${at}[${i}]`, depth + 1)));
  }
  if (actual === 'object' && !Array.isArray(value)) {
    for (const k of s.required || []) if (!(k in value)) out.push({ path: `${at}.${k}`, rule: 'required' });
    const props = s.properties || {};
    for (const [k, v] of Object.entries(value)) {
      if (props[k]) out.push(...validateSchema(props[k], v, root, `${at}.${k}`, depth + 1));
      else if (s.additionalProperties === false) out.push({ path: `${at}.${k}`, rule: 'additionalProperties' });
      else if (s.additionalProperties && typeof s.additionalProperties === 'object') out.push(...validateSchema(s.additionalProperties, v, root, `${at}.${k}`, depth + 1));
    }
  }
  return out.slice(0, 50);
}

// ------------------------------------------------------------------------------------------------ suite generation
/**
 * The test suite of an API from its (bundled) OpenAPI document.
 * opts: { proxy, basePath, secured (default true), mtls, apiKeyHeader, payloadLimitBytes, apiScopes (API-wide scopes),
 *         scopesEnforced (false for API-key authentication: no 403 test) }
 */
function generateSuite(oas, opts = {}) {
  const root = oas || {};
  const tests = [];
  const operations = [];
  const secured = opts.secured !== false;
  for (const [p, item] of Object.entries(root.paths || {})) {
    if (!item || typeof item !== 'object') continue;
    const shared = Array.isArray(item.parameters) ? item.parameters : [];
    for (const method of METHODS) {
      const op = item[method];
      if (!op || typeof op !== 'object') continue;
      const opId = typeof op.operationId === 'string' && op.operationId ? op.operationId : `${method}${p.replace(/[^A-Za-z0-9]+/g, '_')}`;
      const params = [...shared, ...(Array.isArray(op.parameters) ? op.parameters : [])].map((x) => deref(root, x)).filter((x) => x && x.name && x.in);
      const responses = op.responses || {};
      const codes = Object.keys(responses);
      const ok = codes.filter((c) => /^2\d\d$/.test(c));
      const schemaOf = (code) => {
        const r = deref(root, responses[code]);
        const m = r && mediaJson(r.content);
        return m && m.schema ? m.schema : null;
      };
      const reqBody = deref(root, op.requestBody);
      const bodyMedia = reqBody ? mediaJson(reqBody.content) : null;
      const bodySchema = bodyMedia && bodyMedia.schema ? flat(root, bodyMedia.schema) : null;
      const opSecurity = op.security !== undefined ? op.security : root.security;
      const opSecured = secured && !(Array.isArray(opSecurity) && opSecurity.length === 0);
      const opScopes = (Array.isArray(opSecurity) ? opSecurity : []).flatMap((req) => Object.values(req || {}).flat());
      const scopes = opts.scopesEnforced === false ? [] : [...new Set([...opScopes, ...(opts.apiScopes || [])].filter((x) => typeof x === 'string' && x))];

      // path / query values from examples
      const pathVals = {};
      const missingExamples = [];
      for (const prm of params.filter((x) => x.in === 'path')) {
        const ex = paramExample(root, prm);
        pathVals[prm.name] = ex.value;
        if (!ex.explicit) missingExamples.push(prm.name);
      }
      const query = {};
      for (const prm of params.filter((x) => x.in === 'query' && x.required)) query[prm.name] = paramExample(root, prm).value;
      const headers = {};
      for (const prm of params.filter((x) => x.in === 'header' && x.required && !/^(authorization|x-api-key|apikey)$/i.test(x.name))) {
        headers[prm.name] = /^idempotency-key$/i.test(prm.name) ? '{{uuid}}' : String(paramExample(root, prm).value);
      }
      const fill = (vals) => p.replace(/\{([^}]+)\}/g, (_m, n) => encodeURIComponent(String(vals[n] !== undefined && vals[n] !== null ? vals[n] : '')));
      const body = bodyMedia ? mediaExample(root, bodyMedia) : null;
      const base = { operationId: opId, method: method.toUpperCase(), pathTemplate: p, path: fill(pathVals), query, headers };
      const add = (kind, t) => tests.push({ id: `${opId}.${kind}`, kind, category: KINDS[kind].category, name: `${opId}: ${KINDS[kind].label}`, ...base, ...t });
      const opTests = [];
      const before = tests.length;

      // positive
      if (ok.length) {
        add('POSITIVE', {
          body: body ? body.value : undefined,
          auth: opSecured ? 'primary' : 'none',
          expect: { status: ok.map(Number), schemas: Object.fromEntries(ok.filter((c) => schemaOf(c)).map((c) => [c, schemaOf(c)])) },
          ...(missingExamples.length ? { skip: `no example for path parameter(s) ${missingExamples.join(', ')} – add one to the contract` } : {}),
          ...(body && !body.explicit ? { note: 'request body built from the schema (no example in the contract)' } : {}),
          mutating: method !== 'get',
        });
      }
      if (opSecured) {
        add('AUTH_MISSING', { body: body ? body.value : undefined, auth: 'none', expect: { status: opts.mtls ? [401, 403] : [401], errorModel: true }, mutating: false });
        if (scopes.length) add('SCOPE_WRONG', { body: body ? body.value : undefined, auth: 'limited', expect: { status: [403], errorModel: true }, scopes, mutating: false });
      }
      const pathParams = params.filter((x) => x.in === 'path');
      if (pathParams.length && responses['404'] && method !== 'post') {
        const vals = { ...pathVals };
        let possible = true;
        for (const prm of pathParams) {
          const u = unknownValue(root, prm, pathVals[prm.name]);
          if (u === null) possible = false;
          else vals[prm.name] = u;
        }
        if (possible)
          add('NOT_FOUND', { path: fill(vals), body: body ? body.value : undefined, auth: opSecured ? 'primary' : 'none', expect: { status: [404], errorModel: true }, mutating: method !== 'get' });
      }
      if (bodySchema && ['post', 'put', 'patch'].includes(method)) {
        const required = (bodySchema.required || []).filter((k) => bodySchema.properties && bodySchema.properties[k]);
        const invalid = required.length ? {} : bodySchema.type === 'object' || bodySchema.properties ? [] : { apimTestInvalid: true };
        if (required.length || bodySchema.type === 'object' || bodySchema.properties)
          add('BODY_INVALID', { body: invalid, auth: opSecured ? 'primary' : 'none', expect: { status: [400], errorModel: true }, mutating: false });
        const longField = Object.entries(bodySchema.properties || {}).find(([, v]) => {
          const f = flat(root, v);
          return f && f.type === 'string' && typeof f.maxLength === 'number' && f.maxLength < 100000;
        });
        if (longField && body && body.value && typeof body.value === 'object' && !Array.isArray(body.value)) {
          const max = flat(root, longField[1]).maxLength;
          add('STRING_TOO_LONG', { body: { ...body.value, [longField[0]]: 'x'.repeat(max + 1) }, field: longField[0], auth: opSecured ? 'primary' : 'none', expect: { status: [400], errorModel: true }, mutating: false });
        }
        if (opts.payloadLimitBytes && opts.payloadLimitBytes > 0)
          add('PAYLOAD_TOO_LARGE', { bodySize: opts.payloadLimitBytes + 1024, auth: opSecured ? 'primary' : 'none', expect: { status: [413], errorModel: true }, mutating: false });
      }
      for (const t of tests.slice(before)) opTests.push(t.kind);
      operations.push({ operationId: opId, method: method.toUpperCase(), path: p, kinds: opTests, positive: opTests.includes('POSITIVE'), negative: opTests.filter((k) => k !== 'POSITIVE').length });
    }
  }
  // one rate-limit test per API, on the first read operation (profile "traffic" only)
  const firstGet = tests.find((t) => t.kind === 'POSITIVE' && t.method === 'GET' && !t.skip);
  if (firstGet)
    tests.push({ ...firstGet, id: `${firstGet.operationId}.RATE_LIMIT`, kind: 'RATE_LIMIT', category: 'TRAFFIC', name: `${firstGet.operationId}: ${KINDS.RATE_LIMIT.label}`, expect: { status: [429], errorModel: true }, maxCalls: 300, note: undefined });
  const suite = {
    schema: SCHEMA,
    proxy: opts.proxy || null,
    basePath: opts.basePath || '',
    apiKeyHeader: opts.apiKeyHeader || 'x-api-key',
    errorModel: ERROR_MODEL,
    components: root.components || {},
    operations,
    tests,
  };
  suite.hash = suiteHash(suite);
  return suite;
}

function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object')
    return `{${Object.keys(v)
      .filter((k) => v[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`)
      .join(',')}}`;
  return JSON.stringify(v === undefined ? null : v);
}
/** Identity of a suite: sha256 over its tests and schemas (not over the hash itself). */
function suiteHash(suite) {
  const { hash, ...rest } = suite;
  return `sha256:${crypto.createHash('sha256').update(canonical(rest)).digest('hex')}`;
}

/** Generated coverage: operations with a positive and at least one negative test. */
function coverage(suite) {
  const ops = suite.operations || [];
  const covered = ops.filter((o) => o.positive && o.negative > 0).length;
  return { operations: ops.length, withPositive: ops.filter((o) => o.positive).length, withNegative: ops.filter((o) => o.negative > 0).length, covered, pct: ops.length ? Math.round((covered / ops.length) * 100) : null };
}

// ------------------------------------------------------------------------------------------------ running
function parseJson(text) {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch (e) {
    return { ok: false };
  }
}
function credentialHeaders(cred, suite, token) {
  if (!cred) return {};
  if (token) return { Authorization: `Bearer ${token}` };
  if (cred.bearer) return { Authorization: `Bearer ${cred.bearer}` };
  if (cred.apiKey) return { [suite.apiKeyHeader || 'x-api-key']: cred.apiKey };
  return {};
}
async function tokenFor(cred, request) {
  if (!cred || !cred.clientId || !cred.clientSecret || !cred.tokenUrl) return null;
  const form = `grant_type=client_credentials${cred.scope ? `&scope=${encodeURIComponent(cred.scope)}` : ''}`;
  const basic = Buffer.from(`${cred.clientId}:${cred.clientSecret}`).toString('base64');
  const r = await request({ method: 'POST', url: cred.tokenUrl, headers: { Authorization: `Basic ${basic}`, 'Content-Type': 'application/x-www-form-urlencoded' }, body: form });
  const j = parseJson(r.body || '');
  if (r.status !== 200 || !j.ok || typeof j.value.access_token !== 'string') throw new Error(`the test token endpoint answered HTTP ${r.status}`);
  return j.value.access_token;
}

/**
 * Runs the suite. opts: { baseUrl, credentials, profile, request(req) → Promise<{status, headers, body}> }.
 * Returns results [{id, kind, category, operationId, status: PASS|FAIL|SKIP, httpStatus, durationMs, violations, reason}].
 */
async function runSuite(suite, opts = {}) {
  const profile = PROFILES[opts.profile || 'full'] || PROFILES.full;
  const request = opts.request || httpRequest;
  const creds = opts.credentials || null;
  const tokens = {};
  const results = [];
  for (const t of suite.tests || []) {
    if (!profile(t)) continue;
    const base = { id: t.id, kind: t.kind, category: t.category, operationId: t.operationId };
    if (t.skip) {
      results.push({ ...base, status: 'SKIP', reason: t.skip });
      continue;
    }
    const cred = t.auth === 'primary' ? creds : t.auth === 'limited' ? creds && creds.limited : null;
    if (t.auth !== 'none' && !cred) {
      results.push({ ...base, status: 'SKIP', reason: t.auth === 'limited' ? 'no limited test credential (without the operation scopes)' : 'no test credential for this environment' });
      continue;
    }
    let token = null;
    try {
      if (cred && cred.clientId) {
        const k = t.auth;
        if (tokens[k] === undefined) tokens[k] = await tokenFor(cred, request);
        token = tokens[k];
      }
    } catch (e) {
      results.push({ ...base, status: 'FAIL', reason: `no test token: ${e.message}`, violations: [] });
      continue;
    }
    const qs = Object.entries(t.query || {})
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`)
      .join('&');
    const url = `${String(opts.baseUrl || '').replace(/\/$/, '')}${suite.basePath || ''}${t.path}${qs ? `?${qs}` : ''}`;
    const headers = { Accept: 'application/json', 'X-Correlation-Id': `apim-test-${crypto.randomUUID()}`, ...credentialHeaders(cred, suite, token) };
    for (const [k, v] of Object.entries(t.headers || {})) headers[k] = v === '{{uuid}}' ? crypto.randomUUID() : v;
    let body;
    if (t.bodySize) body = JSON.stringify({ apimTestPadding: 'x'.repeat(t.bodySize) });
    else if (t.body !== undefined && t.method !== 'GET' && t.method !== 'DELETE') body = JSON.stringify(t.body);
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const started = Date.now();
    let res;
    try {
      if (t.kind === 'RATE_LIMIT') {
        for (let i = 0; i < (t.maxCalls || 300); i++) {
          res = await request({ method: t.method, url, headers, body });
          if (res.status === 429) break;
        }
      } else res = await request({ method: t.method, url, headers, body });
    } catch (e) {
      results.push({ ...base, status: 'FAIL', reason: `no answer: ${e.code || e.message}`, violations: [], durationMs: Date.now() - started });
      continue;
    }
    const violations = [];
    if (!t.expect.status.includes(res.status)) violations.push({ path: 'status', rule: `expected ${t.expect.status.join('|')}` });
    const ctype = String((res.headers && (res.headers['content-type'] || res.headers['Content-Type'])) || '');
    const schema = t.expect.schemas && t.expect.schemas[String(res.status)];
    const errorCheck = res.status >= 400 && (t.expect.errorModel || t.kind === 'POSITIVE');
    if ((schema || errorCheck) && res.body) {
      if (!/json/i.test(ctype)) violations.push({ path: 'content-type', rule: 'json' });
      else {
        const j = parseJson(res.body);
        if (!j.ok) violations.push({ path: '$', rule: 'json' });
        else {
          if (schema && !errorCheck) violations.push(...validateSchema(schema, j.value, { components: suite.components }).map((v) => ({ ...v, contract: true })));
          if (errorCheck) violations.push(...validateSchema(ERROR_MODEL, j.value, {}).map((v) => ({ ...v, contract: true, errorModel: true })));
        }
      }
    } else if (errorCheck && !res.body) violations.push({ path: '$', rule: 'error body missing', contract: true, errorModel: true });
    results.push({ ...base, status: violations.length ? 'FAIL' : 'PASS', httpStatus: res.status, durationMs: Date.now() - started, violations: violations.slice(0, 20) });
  }
  return results;
}

/** Totals for the record line and the portal. */
function summarize(suite, results) {
  const count = (st) => results.filter((r) => r.status === st).length;
  const byCategory = {};
  for (const c of CATEGORIES) byCategory[c] = { passed: 0, failed: 0, skipped: 0 };
  for (const r of results) {
    const c = byCategory[r.category] || (byCategory[r.category] = { passed: 0, failed: 0, skipped: 0 });
    c[r.status === 'PASS' ? 'passed' : r.status === 'FAIL' ? 'failed' : 'skipped']++;
  }
  const contract = results.filter((r) => r.status === 'FAIL' && (r.violations || []).some((v) => v.contract)).length;
  byCategory.CONTRACT.failed = contract;
  const security = results.filter((r) => r.status === 'FAIL' && r.category === 'SECURITY').length;
  const ops = suite.operations || [];
  const ran = (op, pred) => results.some((r) => r.operationId === op.operationId && r.status !== 'SKIP' && pred(r));
  const executed = ops.filter((o) => ran(o, (r) => r.kind === 'POSITIVE') && ran(o, (r) => r.kind !== 'POSITIVE')).length;
  return {
    result: count('FAIL') ? 'fail' : count('PASS') ? 'pass' : 'none',
    passed: count('PASS'),
    failed: count('FAIL'),
    skipped: count('SKIP'),
    contract,
    security,
    coverage: ops.length ? Math.round((executed / ops.length) * 100) : null,
    byCategory,
  };
}

// ------------------------------------------------------------------------------------------------ records
/**
 * Every pipeline that ran the suite writes one test record line next to its release record (build description):
 *   apim-tests artifact=orders-v1 env=uat rev=7 suite=sha256:… profile=full result=pass passed=14 failed=0 skipped=2 contract=0 security=0 coverage=100
 */
const TEST_RECORD_FIELDS = ['artifact', 'env', 'rev', 'suite', 'profile', 'result', 'passed', 'failed', 'skipped', 'contract', 'security', 'coverage'];
function formatTestRecord(r) {
  return ['apim-tests', ...TEST_RECORD_FIELDS.filter((k) => r[k] !== undefined && r[k] !== null && r[k] !== '').map((k) => `${k}=${String(r[k]).replace(/\s+/g, '_')}`)].join(' ');
}
function parseTestRecord(text) {
  if (typeof text !== 'string') return null;
  const m = text.match(/apim-tests((?:\s+[a-z]+=\S+)+)/);
  if (!m) return null;
  const out = {};
  for (const kv of m[1].trim().split(/\s+/)) {
    const i = kv.indexOf('=');
    const k = kv.slice(0, i);
    if (TEST_RECORD_FIELDS.includes(k)) out[k] = kv.slice(i + 1);
  }
  return out.artifact && out.env && out.result ? out : null;
}

// ------------------------------------------------------------------------------------------------ CLI
function httpRequest(req) {
  return new Promise((resolve, reject) => {
    const u = new URL(req.url);
    const mod = u.protocol === 'http:' ? require('http') : require('https');
    const options = { method: req.method, headers: { ...(req.headers || {}) }, timeout: 30000 };
    if (process.env.APIM_TEST_CERT_FILE && process.env.APIM_TEST_KEY_FILE) {
      options.cert = fs.readFileSync(process.env.APIM_TEST_CERT_FILE);
      options.key = fs.readFileSync(process.env.APIM_TEST_KEY_FILE);
    }
    if (req.body !== undefined) options.headers['Content-Length'] = Buffer.byteLength(req.body);
    const r = mod.request(u, options, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (c) => {
        size += c.length;
        if (size <= 2 * 1024 * 1024) chunks.push(c);
      });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    r.on('timeout', () => r.destroy(Object.assign(new Error('timeout'), { code: 'TIMEOUT' })));
    r.on('error', reject);
    if (req.body !== undefined) r.write(req.body);
    r.end();
  });
}
async function apigeeHost(org, env, tokenFile) {
  const token = fs.readFileSync(tokenFile, 'utf8').trim();
  const get = async (url) => {
    const r = await httpRequest({ method: 'GET', url, headers: { Authorization: `Bearer ${token}` } });
    if (r.status !== 200) throw new Error(`Apigee API answered HTTP ${r.status} for ${url.replace(/\?.*$/, '')}`);
    return JSON.parse(r.body);
  };
  const api = `https://apigee.googleapis.com/v1/organizations/${encodeURIComponent(org)}`;
  const groups = (await get(`${api}/envgroups`)).environmentGroups || [];
  for (const g of groups) {
    const att = (await get(`${api}/envgroups/${encodeURIComponent(g.name)}/attachments`)).environmentGroupAttachments || [];
    if (att.some((a) => a.environment === env) && (g.hostnames || []).length) return g.hostnames[0];
  }
  throw new Error(`no environment group with a hostname is attached to ${env}`);
}
function arg(argv, name, fallback) {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : fallback;
}
async function main(argv) {
  const cmd = argv[0];
  if (cmd !== 'run') {
    process.stderr.write('usage: node ci/scripts/api-tests.js run --suite tests/api/<proxy>.json --env <env> [--rev N] [--base-url URL | --hosts FILE | --org ORG --token-file FILE] [--profile full|smoke|traffic] [--settings ci/quality-gates.json] [--report FILE] [--record FILE]\n');
    return 2;
  }
  const suite = JSON.parse(fs.readFileSync(arg(argv, 'suite'), 'utf8'));
  const env = arg(argv, 'env', '');
  const profile = arg(argv, 'profile', 'full');
  let setting = 'warn';
  const settingsFile = arg(argv, 'settings', 'ci/quality-gates.json');
  if (fs.existsSync(settingsFile)) {
    try {
      const v = JSON.parse(fs.readFileSync(settingsFile, 'utf8')).apiTests;
      if (['off', 'warn', 'block'].includes(v)) setting = v;
    } catch (e) {
      /* invalid settings: the quality gates report it */
    }
  }
  const record = { artifact: suite.proxy, env, rev: arg(argv, 'rev', ''), suite: suite.hash || suiteHash(suite), profile };
  const write = (rec, report) => {
    const line = formatTestRecord(rec);
    fs.writeFileSync(arg(argv, 'record', '.test-record'), `${line}\n`);
    fs.writeFileSync(arg(argv, 'report', 'api-tests-report.json'), `${JSON.stringify({ schema: SCHEMA, ...report, record: line }, null, 2)}\n`);
    process.stdout.write(`${line}\n`);
  };
  if (setting === 'off') {
    write({ ...record, result: 'off' }, { setting, results: [] });
    return 0;
  }
  let baseUrl = arg(argv, 'base-url');
  if (!baseUrl) {
    const hostsFile = arg(argv, 'hosts', 'ci/test-hosts.json');
    const hosts = fs.existsSync(hostsFile) ? JSON.parse(fs.readFileSync(hostsFile, 'utf8')) : {};
    const host = hosts[env] || (arg(argv, 'org') && arg(argv, 'token-file') ? await apigeeHost(arg(argv, 'org'), env, arg(argv, 'token-file')) : null);
    if (!host) throw new Error(`no host for ${env}: pass --base-url, add it to ci/test-hosts.json or pass --org and --token-file`);
    baseUrl = /^https?:\/\//.test(host) ? host : `https://${host}`;
  }
  let credentials = null;
  if (process.env.APIM_TEST_CREDENTIALS) {
    try {
      credentials = JSON.parse(process.env.APIM_TEST_CREDENTIALS);
    } catch (e) {
      throw new Error('APIM_TEST_CREDENTIALS is not valid JSON'); /* never print it */
    }
  }
  const results = await runSuite(suite, { baseUrl, credentials, profile });
  const sum = summarize(suite, results);
  for (const r of results) {
    const why = r.status === 'FAIL' ? ` ${r.reason || (r.violations || []).map((v) => `${v.path} ${v.rule}`).join('; ')}` : r.status === 'SKIP' ? ` (${r.reason})` : '';
    process.stdout.write(`${r.status.padEnd(4)} ${String(r.httpStatus || '').padEnd(3)} ${r.id}${why}\n`);
  }
  write({ ...record, ...sum, byCategory: undefined }, { setting, baseHost: new URL(baseUrl).host, summary: sum, results });
  return sum.result === 'fail' && setting === 'block' ? 1 : 0;
}

if (require.main === module)
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (e) => {
      process.stderr.write(`api-tests: ${e.message}\n`);
      process.exit(2);
    },
  );

module.exports = {
  SCHEMA, KINDS, CATEGORIES, PROFILES, ERROR_MODEL, generateSuite, suiteHash, coverage, validateSchema, runSuite, summarize,
  formatTestRecord, parseTestRecord, TEST_RECORD_FIELDS, exampleOf, unknownValue,
};
