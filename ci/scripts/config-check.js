#!/usr/bin/env node
/*
 * F7 Configuration, Environments & Secrets – pre-deploy configuration completeness check.
 *
 * Before a proxy is deployed to an environment, every target server, environment KVM (and the literal keys the proxy
 * reads) and environment property set (propertyset.<name>.<key>) the bundle references must exist for that
 * environment: as a file in the config folder (without CHANGE-ME placeholders) and, when TOKEN and ENV_URL are set,
 * live in Apigee. A missing one would only show up as a runtime error after the deployment.
 *
 * Used by ci/scripts/apigee-deploy.sh (manual release-prod / release-nonprod releases) and by the API Developer Portal
 * (services/portal-api/src/modules/config/config.references.ts loads this file), so the rules exist once.
 *
 * Usage:  node ci/scripts/config-check.js --bundle proxies/<name>/apiproxy --folder <config folder> [--platform-kvms a,b]
 * Env:    TOKEN + ENV_URL (https://apigee.googleapis.com/v1/organizations/<org>/environments/<env>) for the live check
 * Exit:   0 = complete, 1 = something is missing (the list is printed), 2 = usage error
 * A referenced item without a file that IS live (configured outside the repo) is a warning (NOT_IN_GIT), not a failure.
 * Needs Node 18+ (fetch). No npm packages.
 */
'use strict';
const fs = require('fs');
const path = require('path');

const PLACEHOLDER = 'CHANGE-ME';
/** KVMs filled by the platform frameworks (error catalogue, F4 traffic limits, F5 observability, SQL injection protection), not by the API team. */
const DEFAULT_PLATFORM_KVMS = ['error-catalog', 'traffic-limits', 'observability-config', 'sqli-protection'];

const unique = (xs) => [...new Set(xs)].sort();

/** Folder layout of the environment configuration in the APIM repo. */
const paths = {
  targetserver: (folder, name) => `targetservers/${folder}/${name}.json`,
  kvm: (folder, name) => `kvms/${folder}/${name}.json`,
  /** framework KVMs: one file per API, all merged into the same environment KVM */
  frameworkKvmDir: (folder) => `kvms/${folder}/framework/`,
  propertyset: (folder, name) => `propertysets/${folder}/${name}.properties`,
};

/** Java-style .properties (key=value or key: value; # and ! comments; no multi-line values). */
function parseProperties(text) {
  const out = {};
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith('!')) continue;
    const m = /^([^=:\s]+)\s*[=:]\s*(.*)$/.exec(line) || /^([^=:\s]+)\s*$/.exec(line);
    if (m) out[m[1]] = m[2] === undefined ? '' : m[2];
  }
  return out;
}

/**
 * What a proxy bundle needs from its environment.
 * @param files [{ path, content }] – every file of the bundle (path relative to the apiproxy folder or with it)
 * @returns {{ targetServers: string[], kvms: {name: string, keys: string[], dynamicKeys: boolean}[], frameworkKvms: same as kvms, propertySets: {name: string, keys: string[]}[] }}
 */
function bundleReferences(files) {
  const targetServers = [];
  const kvms = new Map();
  const frameworkKvms = new Map();
  const props = new Map();
  // property sets shipped inside the bundle (proxy scope) satisfy their own references
  const bundled = new Set(
    files.map((f) => /(?:^|\/)resources\/properties\/([^/]+)\.properties$/.exec(f.path)).filter(Boolean).map((m) => m[1]),
  );
  for (const f of files) {
    const text = String(f.content || '');
    if (/\.xml$/i.test(f.path)) {
      for (const m of text.matchAll(/<Server\s+name="([^"]+)"/g)) targetServers.push(m[1]);
      for (const m of text.matchAll(/<KeyValueMapOperations\b[^>]*\bmapIdentifier="([^"]+)"[^>]*>([\s\S]*?)<\/KeyValueMapOperations>/g)) {
        const scope = (/<Scope>\s*([a-z]+)\s*<\/Scope>/.exec(m[2]) || [])[1] || 'environment';
        if (scope !== 'environment') continue; // proxy / organization scoped maps are not environment configuration
        const k = kvms.get(m[1]) || { name: m[1], keys: [], dynamicKeys: false };
        for (const g of m[2].matchAll(/<Get\b[^>]*>([\s\S]*?)<\/Get>/g)) {
          const params = [...g[1].matchAll(/<Parameter(\s+ref="[^"]*")?\s*>([^<]*)<\/Parameter>|<Parameter\s+ref="[^"]*"\s*\/>/g)];
          if (params.length !== 1 || params[0][1] || params[0][2] === undefined) k.dynamicKeys = true; // composite or ref keys
          else k.keys.push(params[0][2].trim());
        }
        kvms.set(m[1], k);
      }
      // configuration management: FlowCallouts to sf-config-lookup-v1 read config.input.key of KVM config.input.kvm
      // (a lookup with config.input.required = false may miss its key; a ref instead of a literal cannot be checked)
      for (const m of text.matchAll(/<FlowCallout\b[^>]*>([\s\S]*?)<\/FlowCallout>/g)) {
        const flow = (/<SharedFlowBundle>\s*([^<\s]+)\s*<\/SharedFlowBundle>/.exec(m[1]) || [])[1];
        // target response handling: the proxy's rules are the entry tresp.input.key of KVM target-responses
        const rules = flow === 'sf-target-response-v1' && /<Parameter\s+name="tresp\.input\.key"\s*>([^<]+)<\/Parameter>/.exec(m[1]);
        if (rules) frameworkKvms.set('target-responses', [...(frameworkKvms.get('target-responses') || []), rules[1].trim()]);
        if (flow !== 'sf-config-lookup-v1') continue;
        const param = (n) => {
          const p = new RegExp(`<Parameter\\s+name="${n.replace(/\./g, '\\.')}"(\\s+ref="[^"]*")?\\s*(?:\\/>|>([^<]*)<\\/Parameter>)`).exec(m[1]);
          return p ? { ref: !!p[1], value: (p[2] || '').trim() } : undefined;
        };
        const kvm = param('config.input.kvm');
        const key = param('config.input.key');
        const required = param('config.input.required');
        if (!kvm || kvm.ref || !kvm.value || (required && !required.ref && required.value.toLowerCase() === 'false')) continue;
        const k = kvms.get(kvm.value) || { name: kvm.value, keys: [], dynamicKeys: false };
        if (!key || key.ref || !key.value) k.dynamicKeys = true;
        else k.keys.push(key.value);
        kvms.set(kvm.value, k);
      }
    }
    if (/\.(xml|js)$/i.test(f.path)) {
      for (const m of text.matchAll(/propertyset\.([A-Za-z][A-Za-z0-9_]*)\.([A-Za-z0-9_.]*[A-Za-z0-9_])/g)) {
        if (bundled.has(m[1])) continue;
        const p = props.get(m[1]) || { name: m[1], keys: [] };
        p.keys.push(m[2]);
        props.set(m[1], p);
      }
    }
  }
  return {
    targetServers: unique(targetServers),
    kvms: [...kvms.values()].map((k) => ({ name: k.name, keys: unique(k.keys), dynamicKeys: k.dynamicKeys })).sort((a, b) => a.name.localeCompare(b.name)),
    // written by the portal, one file per API (kvms/<env>/framework/<api>/<kvm>.json) – not edited as API configuration
    ...(frameworkKvms.size ? { frameworkKvms: [...frameworkKvms].map(([name, keys]) => ({ name, keys: unique(keys), dynamicKeys: false })) } : {}),
    propertySets: [...props.values()].map((p) => ({ name: p.name, keys: unique(p.keys) })).sort((a, b) => a.name.localeCompare(b.name)),
  };
}

/**
 * Checks the references against the environment's files.
 * @param refs      result of bundleReferences
 * @param repo      { read(path) -> string | undefined, list(prefix) -> string[] }
 * @param folder    config folder (environment name, or "prod")
 * @returns [{ kind, name, status, file, missingKeys?, detail }]  status: OK | PLATFORM | MISSING_FILE | PLACEHOLDER | MISSING_KEYS
 */
function checkCompleteness(refs, repo, folder, platformKvms = DEFAULT_PLATFORM_KVMS) {
  const items = [];
  const placeholder = (text) => String(text).includes(PLACEHOLDER);
  for (const name of refs.targetServers) {
    const file = paths.targetserver(folder, name);
    const text = repo.read(file);
    if (text === undefined) items.push({ kind: 'targetserver', name, file, status: 'MISSING_FILE', detail: `${file} is missing` });
    else if (placeholder(text)) items.push({ kind: 'targetserver', name, file, status: 'PLACEHOLDER', detail: `${file} still contains ${PLACEHOLDER}` });
    else items.push({ kind: 'targetserver', name, file, status: 'OK', detail: '' });
  }
  for (const k of [...refs.kvms, ...(refs.frameworkKvms || [])]) {
    if (platformKvms.includes(k.name)) {
      items.push({ kind: 'kvm', name: k.name, file: '', status: 'PLATFORM', detail: 'filled by a platform framework pipeline' });
      continue;
    }
    const file = paths.kvm(folder, k.name);
    const texts = [];
    const own = repo.read(file);
    if (own !== undefined) texts.push(own);
    for (const p of repo.list(paths.frameworkKvmDir(folder)).filter((p) => p.endsWith(`/${k.name}.json`))) {
      const t = repo.read(p);
      if (t !== undefined) texts.push(t);
    }
    if (!texts.length) {
      items.push({ kind: 'kvm', name: k.name, file, status: 'MISSING_FILE', detail: `${file} is missing` });
      continue;
    }
    if (texts.some(placeholder)) {
      items.push({ kind: 'kvm', name: k.name, file, status: 'PLACEHOLDER', detail: `${file} still contains ${PLACEHOLDER}` });
      continue;
    }
    const keys = new Set();
    for (const t of texts) {
      try {
        for (const e of JSON.parse(t).entries || []) keys.add(e.name);
      } catch {
        items.push({ kind: 'kvm', name: k.name, file, status: 'MISSING_FILE', detail: `${file} is not valid JSON` });
      }
    }
    const missingKeys = k.keys.filter((x) => !keys.has(x));
    items.push(
      missingKeys.length
        ? { kind: 'kvm', name: k.name, file, status: 'MISSING_KEYS', missingKeys, detail: `${file} has no entry ${missingKeys.join(', ')}` }
        : { kind: 'kvm', name: k.name, file, status: 'OK', detail: k.dynamicKeys ? 'some keys are computed at runtime and cannot be checked' : '' },
    );
  }
  for (const p of refs.propertySets) {
    const file = paths.propertyset(folder, p.name);
    const text = repo.read(file);
    if (text === undefined) {
      items.push({ kind: 'propertyset', name: p.name, file, status: 'MISSING_FILE', detail: `${file} is missing` });
      continue;
    }
    if (placeholder(text)) {
      items.push({ kind: 'propertyset', name: p.name, file, status: 'PLACEHOLDER', detail: `${file} still contains ${PLACEHOLDER}` });
      continue;
    }
    const have = parseProperties(text);
    const missingKeys = p.keys.filter((k) => !(k in have));
    items.push(
      missingKeys.length
        ? { kind: 'propertyset', name: p.name, file, status: 'MISSING_KEYS', missingKeys, detail: `${file} has no key ${missingKeys.join(', ')}` }
        : { kind: 'propertyset', name: p.name, file, status: 'OK', detail: '' },
    );
  }
  return items;
}

/** Live presence in the environment (names only – values are never read here). */
async function liveCheck(refs, envUrl, token, platformKvms = DEFAULT_PLATFORM_KVMS) {
  const get = async (url) => {
    const r = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
    if (r.status === 404) return null;
    if (!r.ok) throw new Error(`GET ${url.replace(/\?.*$/, '')} -> HTTP ${r.status}`);
    return r.json();
  };
  const missing = [];
  for (const name of refs.targetServers) if (!(await get(`${envUrl}/targetservers/${encodeURIComponent(name)}`))) missing.push({ kind: 'targetserver', name });
  const maps = (await get(`${envUrl}/keyvaluemaps`)) || [];
  for (const k of [...refs.kvms, ...(refs.frameworkKvms || [])]) if (!platformKvms.includes(k.name) && !maps.includes(k.name)) missing.push({ kind: 'kvm', name: k.name });
  const files = ((await get(`${envUrl}/resourcefiles?type=properties`)) || {}).resourceFile || [];
  for (const p of refs.propertySets) if (!files.some((f) => f.name === p.name)) missing.push({ kind: 'propertyset', name: p.name });
  return missing;
}

function walk(dir, base = dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    return e.isDirectory() ? walk(p, base) : [{ path: path.relative(base, p).split(path.sep).join('/'), content: fs.readFileSync(p, 'utf8') }];
  });
}

/** Repository reader over the working copy (pipeline). */
function fsRepo(root = '.') {
  return {
    read: (p) => (fs.existsSync(path.join(root, p)) ? fs.readFileSync(path.join(root, p), 'utf8') : undefined),
    list: (prefix) => {
      const dir = path.join(root, prefix);
      return fs.existsSync(dir) ? walk(dir).map((f) => prefix + f.path) : [];
    },
  };
}

/**
 * Final verdict per item. `missingLive` = result of liveCheck, or null when the live check did not run.
 *   OK / PLATFORM            fine
 *   NOT_IN_GIT  (warning)    no file, but live in the environment (configured outside the repo – see the drift check)
 *   NOT_LIVE    (problem)    file is fine but the item is not in the environment yet
 *   MISSING     (problem)    no file and not live (or the live check did not run)
 *   PLACEHOLDER, MISSING_KEYS (problem)
 */
function combine(items, missingLive) {
  const notLive = (i) => missingLive !== null && missingLive.some((m) => m.kind === i.kind && m.name === i.name);
  return items.map((i) => {
    if (i.status === 'MISSING_FILE') {
      if (missingLive !== null && !notLive(i)) return { ...i, status: 'NOT_IN_GIT', detail: `${i.file} is missing, but ${i.kind} ${i.name} exists in the environment` };
      return { ...i, status: 'MISSING', detail: `${i.file} is missing${missingLive !== null ? ` and ${i.kind} ${i.name} is not in the environment` : ''}` };
    }
    if (i.status === 'OK' && notLive(i)) return { ...i, status: 'NOT_LIVE', detail: `${i.kind} ${i.name} is not deployed to the environment yet (apigee-${i.kind}-${i.name})` };
    return i;
  });
}

const isProblem = (status) => !['OK', 'PLATFORM', 'NOT_IN_GIT'].includes(status);

async function main(argv) {
  const arg = (n) => {
    const i = argv.indexOf(`--${n}`);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const bundle = arg('bundle');
  const folder = arg('folder');
  if (!bundle || !folder) {
    console.error('usage: config-check.js --bundle <dir> --folder <config folder> [--platform-kvms a,b]');
    return 2;
  }
  const platformKvms = arg('platform-kvms') ? arg('platform-kvms').split(',').map((s) => s.trim()).filter(Boolean) : DEFAULT_PLATFORM_KVMS;
  const refs = bundleReferences(walk(bundle));
  const live = process.env.TOKEN && process.env.ENV_URL;
  const missingLive = live ? await liveCheck(refs, process.env.ENV_URL, process.env.TOKEN, platformKvms) : null;
  if (!live) console.log('(live check skipped: TOKEN / ENV_URL not set)');
  const items = combine(checkCompleteness(refs, fsRepo('.'), folder, platformKvms), missingLive);
  for (const i of items) console.log(`${i.status.padEnd(12)} ${i.kind.padEnd(12)} ${i.name}${i.detail ? `  – ${i.detail}` : ''}`);
  if (!items.length) console.log('The bundle references no target server, environment KVM or property set.');
  const problems = items.filter((i) => isProblem(i.status)).length;
  if (problems) {
    console.error(`Configuration for '${folder}' is incomplete: ${problems} problem(s). Add the files / values (or deploy them), merge, and run again.`);
    return 1;
  }
  console.log(`Configuration for '${folder}' is complete.`);
  return 0;
}

module.exports = { PLACEHOLDER, DEFAULT_PLATFORM_KVMS, paths, parseProperties, bundleReferences, checkCompleteness, liveCheck, combine, isProblem, fsRepo };

if (require.main === module) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (e) => {
      console.error(`ERROR: ${e.message || e}`);
      process.exit(1);
    },
  );
}
