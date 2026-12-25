'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const sodium = require('libsodium-wrappers');
const { names, target, validate, sync } = require('../scripts/sync');

const uuids = Array.from({ length: 7 }, (_, i) =>
  `00000000-0000-0000-0000-${String(i + 1).padStart(12, '0')}`);

function config(provider = 'bitwarden') {
  const refs = provider === 'bitwarden' ? uuids : uuids.map((_, i) => `op://My vault/item ${i}/field`);
  return {
    TARGET_REPOSITORY: 'fx2-t1d/MFS_DEV',
    TARGET_REF: 'main',
    TARGET_WORKFLOW: 'validate_secrets.yml',
    PROVIDER: provider,
    PROVIDER_TOKEN: 'fake-provider-token',
    APP_CLIENT_ID: 'Iv1.123',
    BITWARDEN_REGION: 'us',
    BITWARDEN_BASE_URL: '',
    ...Object.fromEntries(names.map((name, i) => [`REF_${name}`, refs[i]])),
    REF_APP_PRIVATE_KEY: refs[6],
  };
}

function secrets() {
  return {
    ...config(),
    GH_TOKEN: 'fake-app-token',
    ...Object.fromEntries(names.map(name => [name, `fake-${name}-secret`])),
    FASTLANE_KEY: '-----BEGIN PRIVATE KEY-----\nfake-multiline-key\n-----END PRIVATE KEY-----\n',
    MATCH_PASSWORD: 'fake-$"\\password\r\n',
  };
}

test('accepts both provider reference formats and rejects unsafe configuration', () => {
  assert.equal(validate(config()).full, 'fx2-t1d/MFS_DEV');
  assert.equal(validate(config('1password')).owner, 'fx2-t1d');
  assert.throws(() => validate({ ...config(), REF_TEAMID: 'not-a-uuid' }), /UUID/);
  assert.throws(() => validate({ ...config(), REF_GH_PAT: uuids[0] }), /distinct/);
  assert.throws(() => validate({ ...config('1password'), REF_TEAMID: 'op://vault/item' }), /op:\/\//);
  assert.throws(() => validate({ ...config(), BITWARDEN_BASE_URL: 'http://example.test' }), /HTTPS/);
  assert.throws(() => validate({ ...config(), PROVIDER_TOKEN: '' }), /token/);
});

test('rejects target arguments that could alter a command or escape its intended scope', () => {
  for (const overrides of [
    { TARGET_REPOSITORY: '-owner/repo' },
    { TARGET_REPOSITORY: 'owner/repo\nother' },
    { TARGET_REF: '--help' },
    { TARGET_REF: 'main\nother' },
    { TARGET_REF: 'main/../evil' },
    { TARGET_WORKFLOW: '../../evil.yml' },
    { TARGET_WORKFLOW: '--help.yml' },
  ]) assert.throws(() => target({ ...config(), ...overrides }));
});

test('validates all values first, encrypts each exact value and dispatches only after success', async () => {
  await sodium.ready;
  const keys = sodium.crypto_box_keypair();
  const key = sodium.to_base64(keys.publicKey, sodium.base64_variants.ORIGINAL);
  const env = secrets();
  const calls = [];
  await sync(env, (command, args, options) => {
    calls.push({ command, args, options });
    if (calls.length === 1) return { status: 0, stdout: JSON.stringify({ key_id: 'key-id', key }) };
    return { status: 0 };
  });
  assert.equal(calls.length, 8);
  names.forEach((name, i) => {
    const call = calls[i + 1];
    assert.deepEqual(call.args, ['api', '--method', 'PUT', `repos/${env.TARGET_REPOSITORY}/actions/secrets/${name}`, '--input', '-']);
    const body = JSON.parse(call.options.input);
    const ciphertext = sodium.from_base64(body.encrypted_value, sodium.base64_variants.ORIGINAL);
    const plaintext = sodium.crypto_box_seal_open(ciphertext, keys.publicKey, keys.privateKey);
    assert.equal(sodium.to_string(plaintext), env[name]);
    assert.equal(body.key_id, 'key-id');
    for (const secret of names) assert.equal(call.options.env[secret], undefined);
    assert.equal(call.options.env.PROVIDER_TOKEN, undefined);
    assert.equal(call.options.env.GH_TOKEN, env.GH_TOKEN);
    assert.ok(!call.options.input.includes(env[name]));
  });
  assert.deepEqual(calls[7].args, ['workflow', 'run', 'validate_secrets.yml', '--repo', env.TARGET_REPOSITORY, '--ref', 'main']);

  const buildEnv = { ...secrets(), TARGET_WORKFLOW: 'build_mfs.yml' };
  const buildCalls = [];
  await sync(buildEnv, (command, args) => {
    buildCalls.push(args);
    if (buildCalls.length === 1) return { status: 0, stdout: JSON.stringify({ key_id: 'key-id', key }) };
    return { status: 0 };
  });
  assert.deepEqual(buildCalls[7], ['workflow', 'run', 'build_mfs.yml', '--repo', buildEnv.TARGET_REPOSITORY, '--ref', 'main']);

  let invoked = false;
  await assert.rejects(sync({ ...env, MATCH_PASSWORD: '' }, () => { invoked = true; }), /MATCH_PASSWORD/);
  assert.equal(invoked, false);
  await assert.rejects(sync({ ...env, FASTLANE_KEY: 'x'.repeat(48 * 1024 + 1) }, () => {}), /48 KB/);
});

test('does not dispatch on partial write failure and never reports child output', async () => {
  await sodium.ready;
  const key = sodium.to_base64(sodium.crypto_box_keypair().publicKey, sodium.base64_variants.ORIGINAL);
  let calls = 0;
  await assert.rejects(sync(secrets(), () => {
    calls += 1;
    if (calls === 1) return { status: 0, stdout: JSON.stringify({ key_id: 'key-id', key }) };
    return calls === 4 ? { status: 1, stderr: 'fake-leaked-secret' } : { status: 0 };
  }), error => /FASTLANE_KEY_ID/.test(error.message) && !error.message.includes('fake-leaked-secret'));
  assert.equal(calls, 4);
});

test('does not write or dispatch if the target public key is missing or malformed', async () => {
  for (const response of [
    { status: 1, stderr: 'private-error-detail' },
    { status: 0, stdout: 'not-json' },
    { status: 0, stdout: JSON.stringify({ key_id: 'key-id', key: 'invalid' }) },
  ]) {
    let calls = 0;
    await assert.rejects(sync(secrets(), () => { calls += 1; return response; }),
      error => /public key/.test(error.message) && !error.message.includes('private-error-detail'));
    assert.equal(calls, 1);
  }
});

test('reports dispatch failure separately from synchronization failure', async () => {
  await sodium.ready;
  const key = sodium.to_base64(sodium.crypto_box_keypair().publicKey, sodium.base64_variants.ORIGINAL);
  let calls = 0;
  await assert.rejects(sync(secrets(), () => {
    calls += 1;
    if (calls === 1) return { status: 0, stdout: JSON.stringify({ key_id: 'key-id', key }) };
    return { status: calls === 8 ? 1 : 0 };
  }), /updated, but the target workflow could not be started/);
  assert.equal(calls, 8);
});

test('real subprocess encrypts multiline values and suppresses child output', async t => {
  await sodium.ready;
  const keys = sodium.crypto_box_keypair();
  const publicKey = sodium.to_base64(keys.publicKey, sodium.base64_variants.ORIGINAL);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secret-sync-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const log = path.join(dir, 'calls.jsonl');
  const gh = path.join(dir, 'gh');
  fs.writeFileSync(gh, `#!/usr/bin/env node
const fs = require('node:fs');
const data = fs.readFileSync(0, 'utf8');
fs.appendFileSync(process.env.TEST_LOG, JSON.stringify({ args: process.argv.slice(2), data }) + '\\n');
if (process.argv[2] === 'api' && process.argv.length === 4) {
  process.stdout.write(JSON.stringify({ key_id: 'test-key', key: process.env.TEST_PUBLIC_KEY }));
  process.exit(0);
}
process.stdout.write('fake-child-stdout-secret');
process.stderr.write('fake-child-stderr-secret');
if (process.env.TEST_FAIL && process.argv.includes('repos/fx2-t1d/MFS_DEV/actions/secrets/FASTLANE_KEY_ID')) process.exit(1);
`, { mode: 0o700 });
  const env = {
    ...process.env,
    ...secrets(),
    PATH: `${dir}${path.delimiter}${process.env.PATH}`,
    TEST_LOG: log,
    TEST_PUBLIC_KEY: publicKey,
  };
  const script = path.join(__dirname, '../scripts/sync.js');
  const success = spawnSync(process.execPath, [script, 'sync'], { env, encoding: 'utf8' });
  assert.equal(success.status, 0, success.stderr);
  const calls = fs.readFileSync(log, 'utf8').trim().split('\n').map(JSON.parse);
  assert.equal(calls.length, 8);
  const keyCall = calls.find(call => call.args.includes('repos/fx2-t1d/MFS_DEV/actions/secrets/FASTLANE_KEY'));
  const ciphertext = sodium.from_base64(JSON.parse(keyCall.data).encrypted_value, sodium.base64_variants.ORIGINAL);
  assert.equal(sodium.to_string(sodium.crypto_box_seal_open(ciphertext, keys.publicKey, keys.privateKey)), env.FASTLANE_KEY);
  for (const value of [...names.map(name => env[name]), 'fake-child-stdout-secret', 'fake-child-stderr-secret']) {
    assert.ok(!(success.stdout + success.stderr).includes(value));
  }
  fs.writeFileSync(log, '');
  const failure = spawnSync(process.execPath, [script, 'sync'], { env: { ...env, TEST_FAIL: '1' }, encoding: 'utf8' });
  assert.equal(failure.status, 1);
  assert.match(failure.stderr, /FASTLANE_KEY_ID/);
  assert.ok(!(failure.stdout + failure.stderr).includes('fake-child-stderr-secret'));
  assert.equal(fs.readFileSync(log, 'utf8').trim().split('\n').length, 4);
});
