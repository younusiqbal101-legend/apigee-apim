#!/usr/bin/env node
/*
 * F8 golden pipeline – quality gates and release records (API Developer Portal).
 *
 * ONE implementation, used by:
 *   - every proxy / shared flow pipeline (ci/Jenkinsfile.proxy, ci/Jenkinsfile.sharedflow, ci/scripts/apigee-deploy.sh)
 *   - the portal (services/portal-api loads this file: bundle hash, secret scan, release record parsing)
 *
 * Commands
 *   node ci/scripts/quality-gates.js gates --kind proxy|sharedflow --artifact <name> --bundle <dir> [--env <config folder>] [--settings ci/quality-gates.json] [--report gates-report.json]
 *        [--base-ref <git ref of the default branch, for the compat gate>]
 *        runs the gates for one bundle; exit 1 when a blocking gate fails
 *   node ci/scripts/quality-gates.js scan <file or dir> …    secret scan only (configuration files); exit 1 on a finding when blocking
 *   node ci/scripts/quality-gates.js hash --bundle <dir>     prints the bundle hash (sha256:…) of a proxy / shared flow bundle
 *
 * Gates (settings in ci/quality-gates.json, published by the portal's Release policy; defaults below)
 *   spec       proxy carries its OpenAPI document (resources/oas/)            warn
 *   lint       apigeelint --profile apigeex                                   always blocks
 *   secrets    no keys, tokens, passwords or private keys in the files        secretScan: block | warn
 *   unit       node --test tests/unit/<artifact>/                             unitTests: off | when-present | required
 *   spectral   Spectral on the proxy's OpenAPI with .spectral.yaml            spectral: off | warn | block
 *   security   F2: a proxy with a security profile has no authentication of its own; every other proxy authenticates;
 *              approved exceptions in security/exceptions.json                securityBaseline: off | warn | block
 *   compat     F10: the proxy's contract (contracts/<artifact>.json) has no breaking change against the one on --base-ref
 *              (the default branch) without a new major version – ci/scripts/oas-diff.js      breakingChanges: off | warn | block
 *   callout   F5: every ServiceCallout step is followed, in the same flow, by a FlowCallout to sf-callout-log-v1 whose
 *              callout.input.name is that policy (the service callout log entry)             calloutLogging: off | warn | block
 *   (apiTests  F9: generated contract tests after deployment – run by ci/scripts/api-tests.js, not here   apiTests: off | warn | block)
 *
 * The secret scan reports file, line and rule – NEVER the matched text.
 * Node 18+, no dependencies.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const SCHEMA = 'apim-gates v1';
const DEFAULT_SETTINGS = Object.freeze({
  schema: 'apim-quality-gates v1',
  unitTests: 'when-present',
  secretScan: 'block',
  spectral: 'off',
  apigeelintExcluded: 'BN003',
  securityBaseline: 'warn',
  apiTests: 'warn',
  breakingChanges: 'warn',
  calloutLogging: 'block',
});
const ALLOWED = {
  unitTests: ['off', 'when-present', 'required'],
  secretScan: ['block', 'warn'],
  spectral: ['off', 'warn', 'block'],
  securityBaseline: ['off', 'warn', 'block'],
  apiTests: ['off', 'warn', 'block'],
  breakingChanges: ['off', 'warn', 'block'],
  calloutLogging: ['off', 'warn', 'block'],
};

/** Settings from ci/quality-gates.json text (missing / invalid values fall back to the defaults). */
function loadSettings(text) {
  let raw = {};
  if (text) {
    try {
      raw = JSON.parse(text);
    } catch (e) {
      throw new Error(`ci/quality-gates.json is not valid JSON: ${e.message}`);
    }
  }
  const out = { ...DEFAULT_SETTINGS };
  for (const k of Object.keys(ALLOWED)) if (ALLOWED[k].includes(raw[k])) out[k] = raw[k];
  if (typeof raw.apigeelintExcluded === 'string' && /^[A-Z]{2}[0-9]{3}(,[A-Z]{2}[0-9]{3})*$|^$/.test(raw.apigeelintExcluded)) out.apigeelintExcluded = raw.apigeelintExcluded;
  return out;
}

// ------------------------------------------------------------------------------------------------ bundle hash
/**
 * Content hash of a bundle: sha256 over the sorted list "path NUL sha256(content)". Paths start at the bundle folder
 * (apiproxy/… or sharedflowbundle/…), so the same files give the same hash wherever they are checked out.
 * files: [{ path, content (string | Buffer) }] with paths relative to the bundle's parent folder.
 */
function bundleHash(files) {
  const lines = files
    .map((f) => ({ p: f.path.split(path.sep).join('/').replace(/^\.\//, ''), c: Buffer.isBuffer(f.content) ? f.content : Buffer.from(String(f.content), 'utf8') }))
    .filter((f) => !/(^|\/)\.DS_Store$/.test(f.p))
    .sort((a, b) => (a.p < b.p ? -1 : a.p > b.p ? 1 : 0))
    .map((f) => `${f.p}\0${crypto.createHash('sha256').update(f.c).digest('hex')}\n`);
  return `sha256:${crypto.createHash('sha256').update(lines.join('')).digest('hex')}`;
}

/** Files of a bundle folder on disk, paths relative to its parent (apiproxy/…). */
function readBundle(dir) {
  const base = path.dirname(path.resolve(dir));
  const out = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile()) out.push({ path: path.relative(base, full).split(path.sep).join('/'), content: fs.readFileSync(full) });
    }
  };
  walk(path.resolve(dir));
  return out;
}

// ------------------------------------------------------------------------------------------------ secret scan
const SECRET_KEY_NAME = /(pass(word|wd)?|secret|token|api[-_]?key|private[-_]?key|credential)/i;
const RULES = [
  { id: 'private-key', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/ },
  { id: 'gcp-service-account-key', re: /"private_key_id"\s*:\s*"[a-f0-9]{20,}"/ },
  { id: 'google-api-key', re: /AIza[0-9A-Za-z_-]{35}/ },
  { id: 'aws-access-key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: 'github-token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/ },
  { id: 'slack-token', re: /\bxox[abprs]-[A-Za-z0-9-]{10,}/ },
  { id: 'jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ },
  // user:password@host – message templates ({var}) are allowed
  { id: 'credentials-in-url', re: /\b[a-z][a-z0-9+.-]*:\/\/[^/\s:@'"{}<>]+:[^/\s:@'"{}<>]+@[^\s'"<>]+/i },
  // Apigee policies: credentials must come from a variable (ref="…"), never as literal element text
  { id: 'literal-credential-in-policy', re: /<(Password|ClientSecret|ConsumerSecret|PrivateKey|Passphrase|SecretKey)>\s*[^<{\s][^<]*<\/\1>/, ext: /\.xml$/i },
];
// var apiKey = "a1b2…": a secret-like name assigned a literal with letters and digits (JavaScript / Java / Python resources)
const ASSIGN_RE = /([A-Za-z0-9_]*(?:password|passwd|secret|apikey|api_key|token))\s*[:=]\s*(['"])([^'"\s]{12,})\2/gi;
const FLOW_VARIABLE = /^[a-z][a-z0-9_]*(\.[a-z0-9_-]+)+$/i;
const TEXT_EXT = /\.(xml|js|json|ya?ml|properties|txt|md|py|java|sh|groovy|wsdl|xsd|xslt?|html?|csv|env|cfg|conf|ini|pem|key)$/i;

function isBinary(buf) {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

/**
 * Secret findings in files [{ path, content }]: [{ path, line, rule }]. Matched text is never returned.
 * KVM files (kvms/…/*.json) are also checked for plain entries with secret-like names (they need valueFrom.secretManager).
 */
function scanSecrets(files) {
  const findings = [];
  for (const f of files) {
    const buf = Buffer.isBuffer(f.content) ? f.content : Buffer.from(String(f.content), 'utf8');
    if (isBinary(buf)) continue;
    if (!TEXT_EXT.test(f.path) && !/(^|\/)[^.]+$/.test(f.path)) continue;
    const text = buf.toString('utf8');
    const lines = text.split(/\r?\n/);
    lines.forEach((line, i) => {
      for (const r of RULES) if ((!r.ext || r.ext.test(f.path)) && r.re.test(line)) findings.push({ path: f.path, line: i + 1, rule: r.id });
      if (/\.(js|py|java|groovy|properties)$/i.test(f.path)) {
        ASSIGN_RE.lastIndex = 0;
        let m;
        while ((m = ASSIGN_RE.exec(line))) {
          const v = m[3];
          if (FLOW_VARIABLE.test(v) || v.includes('{') || v === 'CHANGE-ME' || !/[0-9]/.test(v) || !/[A-Za-z]/.test(v)) continue;
          findings.push({ path: f.path, line: i + 1, rule: 'hard-coded-secret' });
        }
      }
    });
    if (/(^|\/)kvms\/.+\.json$/.test(f.path)) {
      try {
        const kvm = JSON.parse(text);
        for (const e of kvm.entries || []) {
          if (!e || typeof e.name !== 'string' || e.valueFrom) continue;
          if (SECRET_KEY_NAME.test(e.name) && typeof e.value === 'string' && e.value && e.value !== 'CHANGE-ME') {
            const line = lines.findIndex((l) => l.includes(`"${e.name}"`)) + 1;
            findings.push({ path: f.path, line: line || 1, rule: 'kvm-plain-secret' });
          }
        }
      } catch {
        /* not JSON: the KVM pipeline reports it */
      }
    }
  }
  return findings;
}

// ------------------------------------------------------------------------------------------------ release records
/**
 * Every deploying pipeline writes one release record line, which the job puts into the Jenkins build description:
 *   apim-release kind=proxy artifact=orders-v1 env=uat rev=7 bundle=sha256:… commit=1a2b3c4d action=deploy gates=pass
 * The portal reads it to build the release record (revision per environment, bundle, pipeline).
 */
const RECORD_FIELDS = ['kind', 'artifact', 'env', 'rev', 'bundle', 'commit', 'action', 'gates'];
function formatRecord(r) {
  return ['apim-release', ...RECORD_FIELDS.filter((k) => r[k] !== undefined && r[k] !== null && r[k] !== '').map((k) => `${k}=${String(r[k]).replace(/\s+/g, '_')}`)].join(' ');
}
function parseRecord(text) {
  if (typeof text !== 'string') return null;
  const m = text.match(/apim-release((?:\s+[a-z]+=\S+)+)/);
  if (!m) return null;
  const out = {};
  for (const kv of m[1].trim().split(/\s+/)) {
    const i = kv.indexOf('=');
    const k = kv.slice(0, i);
    if (RECORD_FIELDS.includes(k)) out[k] = kv.slice(i + 1);
  }
  return out.artifact && out.env && out.rev ? out : null;
}

// ------------------------------------------------------------------------------------------------ gates (CLI only)
function run(cmd, args, opts = {}) {
  const { spawnSync } = require('child_process');
  const r = spawnSync(cmd, args, { stdio: 'inherit', ...opts });
  return r.status === null ? 1 : r.status;
}

function runGates({ kind, artifact, bundle, settings, env = '', repoRoot = process.cwd(), baseRef = '' }) {
  const gates = [];
  const add = (name, status, detail) => {
    gates.push({ name, status, detail });
    console.log(`[gate] ${name.padEnd(8)} ${status.padEnd(4)} ${detail}`);
  };
  const files = readBundle(bundle);
  const hash = bundleHash(files);

  // spec
  if (kind === 'proxy') {
    const specs = files.filter((f) => /\/resources\/oas\/[^/]+\.(ya?ml|json)$/i.test(f.path));
    if (specs.length) add('spec', 'PASS', `${specs.map((s) => path.basename(s.path)).join(', ')} in the bundle`);
    else add('spec', 'WARN', 'no OpenAPI document in resources/oas/ – the contract cannot be checked');
  } else add('spec', 'SKIP', 'not a proxy');

  // lint
  const excluded = settings.apigeelintExcluded ? ['--excluded', settings.apigeelintExcluded] : [];
  const lint = run('npx', ['--yes', 'apigeelint@2', '-s', bundle, '-f', 'table.js', '--profile', 'apigeex', ...excluded]);
  add('lint', lint === 0 ? 'PASS' : 'FAIL', lint === 0 ? 'apigeelint: no errors' : 'apigeelint reported errors (see above)');

  // secrets
  const found = scanSecrets(files.map((f) => ({ path: path.posix.join(path.posix.dirname(bundle.split(path.sep).join('/')), f.path), content: f.content })));
  if (!found.length) add('secrets', 'PASS', 'no secrets found');
  else {
    for (const s of found) console.log(`         ${s.path}:${s.line}  ${s.rule}`);
    add('secrets', settings.secretScan === 'block' ? 'FAIL' : 'WARN', `${found.length} possible secret(s): move them to Secret Manager (KVM secret entry)`);
  }

  // unit tests
  const testDir = path.join(repoRoot, 'tests', 'unit', artifact);
  const hasTests = fs.existsSync(testDir) && fs.readdirSync(testDir).some((n) => /\.test\.(c?js|mjs)$/.test(n));
  const hasCode = files.some((f) => /\/resources\/(jsc|py|java)\//.test(f.path));
  if (settings.unitTests === 'off') add('unit', 'SKIP', 'unit tests switched off in ci/quality-gates.json');
  else if (hasTests) {
    const files2 = fs.readdirSync(testDir).filter((n) => /\.test\.(c?js|mjs)$/.test(n)).map((n) => path.join(testDir, n));
    const r = run(process.execPath, ['--test', ...files2]);
    add('unit', r === 0 ? 'PASS' : 'FAIL', r === 0 ? `tests/unit/${artifact}: passed` : `tests/unit/${artifact}: failed`);
  } else if (hasCode && settings.unitTests === 'required') add('unit', 'FAIL', `the bundle has code resources but no tests in tests/unit/${artifact}/`);
  else if (hasCode) add('unit', 'WARN', `code resources without tests (add tests/unit/${artifact}/*.test.js)`);
  else add('unit', 'SKIP', 'no code resources and no tests');

  // spectral
  const ruleset = path.join(repoRoot, '.spectral.yaml');
  const spec = files.find((f) => /\/resources\/oas\/[^/]+\.(ya?ml|json)$/i.test(f.path));
  if (settings.spectral === 'off' || kind !== 'proxy') add('spectral', 'SKIP', settings.spectral === 'off' ? 'switched off in ci/quality-gates.json' : 'not a proxy');
  else if (!fs.existsSync(ruleset)) add('spectral', settings.spectral === 'block' ? 'FAIL' : 'WARN', '.spectral.yaml is missing in the repository root (portal: Governance Rulesets → Export for Spectral / API hub, commit it to the repository root)');
  else if (!spec) add('spectral', 'WARN', 'no OpenAPI document to check');
  else {
    const specPath = path.join(path.dirname(path.resolve(bundle)), spec.path);
    const r = run('npx', ['--yes', '@stoplight/spectral-cli@6', 'lint', specPath, '--ruleset', ruleset, '--fail-severity', 'error']);
    add('spectral', r === 0 ? 'PASS' : settings.spectral === 'block' ? 'FAIL' : 'WARN', r === 0 ? 'no errors' : 'Spectral reported errors (see above)');
  }

  // security (F2)
  const excFile = path.join(repoRoot, 'security', 'exceptions.json');
  let exceptions = null;
  if (fs.existsSync(excFile)) {
    try {
      exceptions = JSON.parse(fs.readFileSync(excFile, 'utf8'));
    } catch (e) {
      console.log(`         security/exceptions.json is not valid JSON – ignored (${e.message})`);
    }
  }
  const sec = securityGate({ kind, artifact, files, exceptions, env, setting: settings.securityBaseline });
  add('security', sec.status, sec.detail);

  // compat (F10)
  const contractPath = `contracts/${artifact}.json`;
  const readContract = (text) => {
    try {
      return text ? JSON.parse(text) : null;
    } catch (e) {
      return undefined;
    }
  };
  const current = kind === 'proxy' && fs.existsSync(path.join(repoRoot, contractPath)) ? readContract(fs.readFileSync(path.join(repoRoot, contractPath), 'utf8')) : null;
  let base = null;
  if (kind === 'proxy' && baseRef && current) {
    const { spawnSync } = require('child_process');
    const r = spawnSync('git', ['show', `${baseRef}:${contractPath}`], { cwd: repoRoot, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
    base = r.status === 0 ? readContract(r.stdout) : null;
  }
  const cg = compatGate({ kind, artifact, current, base, baseRef, setting: settings.breakingChanges });
  for (const line of cg.lines) console.log(`         ${line}`);
  add('compat', cg.status, cg.detail);

  // callout logging (F5)
  const cl = calloutGate({ files, setting: settings.calloutLogging });
  for (const line of cl.findings) console.log(`         ${line}`);
  add('callout', cl.status, cl.detail);

  const failed = gates.filter((g) => g.status === 'FAIL').length;
  const warned = gates.filter((g) => g.status === 'WARN').length;
  return { schema: SCHEMA, kind, artifact, bundleHash: hash, settings, gates, result: failed ? 'FAIL' : warned ? 'WARN' : 'PASS', createdAt: new Date().toISOString() };
}

// ------------------------------------------------------------------------------------------------ compat (F10)
/**
 * The "compat" gate: compares the proxy's contract with the one on the default branch (ci/scripts/oas-diff.js, the same
 * check the portal runs at design upload). current / base: parsed contracts (null = missing, undefined = invalid JSON).
 *   breaking change without a new major version → FAIL ("block") / WARN ("warn"); a major version change inside one
 *   proxy → WARN (a new major is a new proxy -vN). No base contract (new API) or no --base-ref → SKIP.
 */
function compatGate({ kind, artifact, current, base, baseRef, setting, diffModule }) {
  const lines = [];
  if (setting === 'off') return { status: 'SKIP', detail: 'switched off in ci/quality-gates.json', lines };
  if (kind !== 'proxy') return { status: 'SKIP', detail: 'not a proxy', lines };
  if (current === null) return { status: 'SKIP', detail: `no contracts/${artifact}.json (generated by the portal since F10)`, lines };
  if (current === undefined) return { status: setting === 'block' ? 'FAIL' : 'WARN', detail: `contracts/${artifact}.json is not valid JSON`, lines };
  if (!baseRef) return { status: 'SKIP', detail: 'no --base-ref (default branch) to compare with', lines };
  if (!base) return { status: 'SKIP', detail: `no earlier contract on ${baseRef} – a new API`, lines };
  let od = diffModule;
  if (!od) {
    try {
      od = require(path.join(__dirname, 'oas-diff.js'));
    } catch (e) {
      return { status: 'WARN', detail: 'ci/scripts/oas-diff.js is missing – run the APIM repo bootstrap again', lines };
    }
  }
  const r = od.compare(base, current);
  if (!r.findings.length) return { status: 'PASS', detail: `contract unchanged against ${baseRef}`, lines };
  for (const f of r.findings.filter((x) => x.level === 'BREAKING' || x.level === 'WARNING').slice(0, 20))
    lines.push(`${f.level.padEnd(8)} ${f.rule} ${f.operation || ''} ${f.at}`.trim());
  if (r.actualBump === 'major') return { status: 'WARN', detail: `major version change ${r.oldVersion} → ${r.newVersion} inside ${artifact}: a new major version is a new proxy (-v${(od.parseVersion(r.newVersion) || {}).major})`, lines };
  const err = r.problems.find((p) => p.severity === 'error');
  if (err) return { status: setting === 'block' ? 'FAIL' : 'WARN', detail: err.message, lines };
  const warn = r.problems.find((p) => p.severity === 'warn');
  if (warn) return { status: 'WARN', detail: warn.message, lines };
  return { status: 'PASS', detail: `${r.oldVersion} → ${r.newVersion}: compatible (${r.counts.COMPATIBLE} additive, ${r.counts.WARNING} to review)`, lines };
}

// ------------------------------------------------------------------------------------------------ security (F2)
/** Policy types that authenticate the caller (a FlowCallout counts when it calls an authentication shared flow). */
const AUTH_POLICY_TYPES = ['VerifyAPIKey', 'OAuthV2', 'VerifyJWT', 'VerifyJWS', 'ValidateSAMLAssertion'];
/** the legacy authentication framework (SF-AUTH); NOT sf-authz-claim-match-v1, which only authorizes after the baseline */
const AUTH_FLOW_RE = /^SF-AUTH(-v[0-9]+)?$/i;
const THREAT_POLICY_TYPES = ['JSONThreatProtection', 'XMLThreatProtection', 'RegularExpressionProtection'];
/** The guard every proxy generated with a security profile carries (generator/flowPlan.ts SEC_GUARD_STEP). */
const GUARD_POLICY = 'FC-SecurityGuard';

function policyTypes(files) {
  const out = [];
  for (const f of files) {
    if (!/\/policies\/[^/]+\.xml$/i.test(f.path)) continue;
    const text = String(f.content);
    const m = /<\s*([A-Za-z][A-Za-z0-9]*)\b[^>]*\bname\s*=\s*"([^"]+)"/.exec(text.replace(/<\?xml[^>]*\?>/, '').replace(/<!--[\s\S]*?-->/g, ''));
    if (!m) continue;
    const flow = m[1] === 'FlowCallout' ? (/<SharedFlowBundle>\s*([^<\s]+)\s*<\/SharedFlowBundle>/.exec(text) || [])[1] || '' : '';
    out.push({ type: m[1], name: m[2], flow, path: f.path });
  }
  return out;
}

// ------------------------------------------------------------------------------------------------ callout logging (F5)
const CALLOUT_LOG_FLOW = 'sf-callout-log-v1';
const strip = (t) => String(t).replace(/<\?xml[^>]*\?>/, '').replace(/<!--[\s\S]*?-->/g, '');

/** Step names in order, per step list (Request / Response / FaultRule / DefaultFaultRule / SharedFlow) of the flow files. */
function stepLists(files) {
  const out = [];
  for (const f of files) {
    if (!/\/(proxies|targets|sharedflows)\/[^/]+\.xml$/i.test(f.path)) continue;
    const text = strip(f.content);
    const seg = /<(Request|Response|FaultRule|DefaultFaultRule|SharedFlow)\b[^>]*>([\s\S]*?)<\/\1>/g;
    let m;
    while ((m = seg.exec(text))) {
      const steps = [];
      const st = /<Step>([\s\S]*?)<\/Step>/g;
      let s;
      while ((s = st.exec(m[2]))) {
        const n = /<Name>\s*([^<\s]+)\s*<\/Name>/.exec(s[1]);
        if (n) steps.push(n[1]);
      }
      if (steps.length) out.push({ path: f.path, list: m[1], steps });
    }
  }
  return out;
}

/**
 * The "callout" gate (F5 service callout logging). Every ServiceCallout used in a flow must be followed, later in the
 * same step list, by a FlowCallout to sf-callout-log-v1 with <Parameter name="callout.input.name"> = the ServiceCallout's
 * name. Applies to proxies and shared flows. With calloutLogging "warn" a FAIL is reported as WARN; "off" skips it.
 */
function calloutGate({ files, setting }) {
  if (setting === 'off') return { status: 'SKIP', detail: 'switched off in ci/quality-gates.json', findings: [] };
  const policies = policyTypes(files);
  const callouts = new Set(policies.filter((p) => p.type === 'ServiceCallout').map((p) => p.name));
  const loggers = new Map();
  for (const p of policies.filter((x) => x.type === 'FlowCallout' && x.flow === CALLOUT_LOG_FLOW)) {
    const f = files.find((x) => x.path === p.path);
    const m = /<Parameter\s+name\s*=\s*"callout\.input\.name"\s*>\s*([^<]+?)\s*<\/Parameter>/.exec(strip(f ? f.content : ''));
    loggers.set(p.name, m ? m[1] : '');
  }
  const findings = [];
  let used = 0;
  for (const l of stepLists(files)) {
    l.steps.forEach((name, i) => {
      if (!callouts.has(name)) return;
      used++;
      const logged = l.steps.slice(i + 1).some((n) => loggers.get(n) === name);
      if (!logged)
        findings.push(`${l.path} (${l.list}): ServiceCallout ${name} has no FlowCallout to ${CALLOUT_LOG_FLOW} after it with callout.input.name=${name}`);
    });
  }
  if (!used) return { status: 'PASS', detail: 'no ServiceCallout in the flows', findings };
  if (!findings.length) return { status: 'PASS', detail: `${used} ServiceCallout step(s), each logged by ${CALLOUT_LOG_FLOW}`, findings };
  return {
    status: setting === 'block' ? 'FAIL' : 'WARN',
    detail: `${findings.length} ServiceCallout step(s) without ${CALLOUT_LOG_FLOW}: add the FlowCallout right after each (portal: Observability → Log standard → Service callouts)`,
    findings,
  };
}

/**
 * The "security" gate of one proxy bundle. files: [{path, content}]; exceptions: security/exceptions.json content
 * (or null); env: CONFIG_FOLDER of the run (empty = any environment). Returns {status, detail, findings}.
 *   profile proxy (FC-SecurityGuard)  own authentication → FAIL unless an OWN_AUTH exception; own threat policies → WARN
 *   no profile, own authentication     WARN (legacy: move to a security profile) unless a NO_PROFILE exception
 *   no profile, no authentication      FAIL unless a NO_PROFILE exception
 * With securityBaseline "warn" a FAIL is reported as WARN; "off" skips the gate.
 */
function securityGate({ kind, artifact, files, exceptions, env, setting, today }) {
  if (setting === 'off') return { status: 'SKIP', detail: 'switched off in ci/quality-gates.json', findings: [] };
  if (kind !== 'proxy') return { status: 'SKIP', detail: 'not a proxy', findings: [] };
  const day = today || new Date().toISOString().slice(0, 10);
  const valid = ((exceptions && exceptions.exceptions) || []).filter(
    (e) => e && e.proxy === artifact && typeof e.validTo === 'string' && e.validTo >= day && (!env || (Array.isArray(e.environments) && e.environments.includes(env))),
  );
  const has = (rule) => valid.find((e) => e.rule === rule);
  const policies = policyTypes(files);
  const auth = policies.filter((p) => AUTH_POLICY_TYPES.includes(p.type) || (p.type === 'FlowCallout' && AUTH_FLOW_RE.test(p.flow)));
  const threat = policies.filter((p) => THREAT_POLICY_TYPES.includes(p.type));
  const profile = policies.some((p) => p.name === GUARD_POLICY && p.type === 'FlowCallout');
  const findings = [];
  let status = 'PASS';
  let detail;
  const fail = (msg) => {
    findings.push(msg);
    status = 'FAIL';
  };
  const warn = (msg) => {
    findings.push(msg);
    if (status === 'PASS') status = 'WARN';
  };
  if (profile) {
    if (auth.length) {
      const e = has('OWN_AUTH');
      if (e) warn(`own authentication ${auth.map((p) => p.name).join(', ')} next to the baseline – allowed by exception ${e.id} until ${e.validTo}`);
      else fail(`own authentication ${auth.map((p) => p.name).join(', ')} next to the security baseline: remove it (the profile authenticates) or ask Security for an OWN_AUTH exception`);
    }
    if (threat.length) warn(`${threat.map((p) => p.name).join(', ')} duplicate the baseline's threat protection`);
    detail = findings.length ? findings.join('; ') : 'security profile: authentication by sf-security-baseline-v1, guard present';
  } else {
    const e = has('NO_PROFILE');
    if (e) detail = `no security profile – exception ${e.id} until ${e.validTo}`;
    else if (auth.length) {
      warn(`no security profile: the proxy authenticates itself (${auth.map((p) => p.name).join(', ')}); move it to a profile with its next change`);
      detail = findings.join('; ');
    } else {
      fail('no security profile and no authentication policy: every API needs a profile (or a NO_PROFILE exception from Security)');
      detail = findings.join('; ');
    }
  }
  if (status === 'FAIL' && setting !== 'block') status = 'WARN';
  return { status, detail, findings };
}

function listFiles(p) {
  const st = fs.statSync(p);
  if (st.isFile()) return [{ path: p.split(path.sep).join('/'), content: fs.readFileSync(p) }];
  const out = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile()) out.push({ path: full.split(path.sep).join('/'), content: fs.readFileSync(full) });
    }
  };
  walk(p);
  return out;
}

function arg(argv, name, fallback) {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : fallback;
}

function main(argv) {
  const cmd = argv[0];
  const settingsFile = arg(argv, 'settings', 'ci/quality-gates.json');
  const settings = loadSettings(fs.existsSync(settingsFile) ? fs.readFileSync(settingsFile, 'utf8') : '');
  if (cmd === 'hash') {
    const bundle = arg(argv, 'bundle');
    if (!bundle) return usage();
    console.log(bundleHash(readBundle(bundle)));
    return 0;
  }
  if (cmd === 'scan') {
    const targets = argv.slice(1).filter((a) => !a.startsWith('--') && a !== settingsFile);
    if (!targets.length) return usage();
    const found = scanSecrets(targets.filter((t) => fs.existsSync(t)).flatMap(listFiles));
    for (const s of found) console.log(`${s.path}:${s.line}  ${s.rule}`);
    if (!found.length) {
      console.log('secret scan: no secrets found');
      return 0;
    }
    console.error(`secret scan: ${found.length} possible secret(s) – secrets belong in Secret Manager (KVM entry with valueFrom.secretManager)`);
    return settings.secretScan === 'block' ? 1 : 0;
  }
  if (cmd === 'gates') {
    const kind = arg(argv, 'kind');
    const artifact = arg(argv, 'artifact');
    const bundle = arg(argv, 'bundle');
    if (!['proxy', 'sharedflow'].includes(kind) || !artifact || !bundle) return usage();
    if (!fs.existsSync(bundle)) {
      console.error(`ERROR: ${bundle} not found`);
      return 2;
    }
    const report = runGates({ kind, artifact, bundle, settings, env: arg(argv, 'env', ''), baseRef: arg(argv, 'base-ref', '') });
    fs.writeFileSync(arg(argv, 'report', 'gates-report.json'), JSON.stringify(report, null, 2));
    console.log(`Quality gates for ${artifact}: ${report.result} (bundle ${report.bundleHash})`);
    return report.result === 'FAIL' ? 1 : 0;
  }
  return usage();
}

function usage() {
  console.error('usage: quality-gates.js gates --kind proxy|sharedflow --artifact <name> --bundle <dir> [--settings f] [--report f]\n' +
    '       quality-gates.js scan <file|dir>…\n       quality-gates.js hash --bundle <dir>');
  return 2;
}

module.exports = { SCHEMA, DEFAULT_SETTINGS, ALLOWED, loadSettings, bundleHash, readBundle, scanSecrets, formatRecord, parseRecord, RECORD_FIELDS, securityGate, policyTypes, compatGate, calloutGate };

if (require.main === module) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (e) {
    console.error(`ERROR: ${e.message || e}`);
    process.exitCode = 2;
  }
}
