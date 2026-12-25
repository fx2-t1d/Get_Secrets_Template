'use strict';

const fs = require('node:fs');
const { spawnSync } = require('node:child_process');
const sodium = require('libsodium-wrappers');

const names = [
  'TEAMID', 'GH_PAT', 'FASTLANE_KEY_ID', 'FASTLANE_ISSUER_ID',
  'FASTLANE_KEY', 'MATCH_PASSWORD',
];

function fail(message) {
  throw new Error(message);
}

function target(env) {
  const repository = env.TARGET_REPOSITORY || '';
  const match = /^([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\/([A-Za-z0-9_.-]+)$(?![\s\S])/.exec(repository);
  if (!match || match[2] === '.' || match[2] === '..') fail('Invalid target repository.');
  const ref = env.TARGET_REF || '';
  if (!/^[A-Za-z0-9][A-Za-z0-9._/-]*$(?![\s\S])/.test(ref) ||
      ref.includes('..') || ref.includes('//') || ref.endsWith('/') ||
      ref.endsWith('.') || ref.endsWith('.lock')) fail('Invalid target branch.');
  const workflow = env.TARGET_WORKFLOW || '';
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]*\.ya?ml$(?![\s\S])/.test(workflow) ||
      workflow.includes('..')) fail('Invalid target workflow filename.');
  return { owner: match[1], repository: match[2], full: repository, ref, workflow };
}

function validate(env) {
  const dest = target(env);
  if (!['bitwarden', '1password'].includes(env.PROVIDER)) fail('Unsupported secret provider.');
  if (!env.PROVIDER_TOKEN) fail('Provider token is missing.');
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$(?![\s\S])/.test(env.APP_CLIENT_ID || '')) fail('GitHub App client ID is missing or invalid.');
  const refs = names.map(name => env[`REF_${name}`]).concat(env.REF_APP_PRIVATE_KEY);
  if (env.PROVIDER === 'bitwarden') {
    if (!refs.every(ref => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(ref || ''))) {
      fail('Each Bitwarden reference must be a secret UUID.');
    }
    if (!['us', 'eu'].includes(env.BITWARDEN_REGION)) fail('Invalid Bitwarden cloud region.');
    if (env.BITWARDEN_BASE_URL) {
      let url;
      try { url = new URL(env.BITWARDEN_BASE_URL); } catch { fail('Invalid Bitwarden base URL.'); }
      if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
        fail('Bitwarden base URL must be an HTTPS URL without credentials, query, or fragment.');
      }
    }
  } else if (!refs.every(ref => /^op:\/\/[^/\r\n]+\/[^/\r\n]+\/[^\r\n]+$/.test(ref || ''))) {
    fail('Each 1Password reference must be an op://vault/item/field reference.');
  }
  if (new Set(refs).size !== refs.length) fail('Each secret must have a distinct reference.');
  return dest;
}

async function sync(env, run = spawnSync) {
  const dest = target(env);
  if (!env.GH_TOKEN) fail('GitHub App token is missing.');
  for (const name of names) {
    const value = env[name];
    if (!value) fail(`Required secret ${name} is missing.`);
    if (Buffer.byteLength(value, 'utf8') > 48 * 1024) fail(`Secret ${name} exceeds GitHub's 48 KB limit.`);
  }

  const childEnv = { ...env, GH_HOST: 'github.com', GH_PROMPT_DISABLED: '1', GH_NO_UPDATE_NOTIFIER: '1' };
  for (const name of names) delete childEnv[name];
  delete childEnv.GITHUB_TOKEN;
  delete childEnv.PROVIDER_TOKEN;
  delete childEnv.APP_PRIVATE_KEY;

  function invoke(args, input, failure) {
    const result = run('gh', args, { env: childEnv, input, stdio: ['pipe', 'ignore', 'pipe'] });
    if (result.error || result.status !== 0) fail(failure);
  }

  const keyResult = run('gh', ['api', `repos/${dest.full}/actions/secrets/public-key`],
    { env: childEnv, stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8' });
  if (keyResult.error || keyResult.status !== 0) fail('Failed to retrieve the target public key.');
  let publicKey;
  try {
    publicKey = JSON.parse(keyResult.stdout);
  } catch {
    fail('The target public key response was invalid.');
  }
  if (!publicKey || typeof publicKey.key_id !== 'string' || typeof publicKey.key !== 'string') {
    fail('The target public key response was invalid.');
  }
  await sodium.ready;
  let key;
  try {
    key = sodium.from_base64(publicKey.key, sodium.base64_variants.ORIGINAL);
  } catch {
    fail('The target public key response was invalid.');
  }
  if (key.length !== sodium.crypto_box_PUBLICKEYBYTES) fail('The target public key response was invalid.');
  for (const name of names) {
    const encrypted = sodium.crypto_box_seal(sodium.from_string(env[name]), key);
    const input = JSON.stringify({
      encrypted_value: sodium.to_base64(encrypted, sodium.base64_variants.ORIGINAL),
      key_id: publicKey.key_id,
    });
    invoke(['api', '--method', 'PUT', `repos/${dest.full}/actions/secrets/${name}`, '--input', '-'],
      input, `Failed to update ${name}; the target workflow was not started. Some secrets may already have changed.`);
  }
  invoke(['workflow', 'run', dest.workflow, '--repo', dest.full, '--ref', dest.ref], undefined,
    'Secrets were updated, but the target workflow could not be started.');
  console.log('Secrets updated and target workflow queued.');
}

async function main() {
  try {
    if (process.argv[2] === 'validate') {
      const dest = validate(process.env);
      const region = process.env.BITWARDEN_BASE_URL ? '' : process.env.BITWARDEN_REGION;
      fs.appendFileSync(process.env.GITHUB_OUTPUT, `owner=${dest.owner}\nrepository=${dest.repository}\nregion=${region || ''}\n`);
    } else if (process.argv[2] === 'sync') {
      await sync(process.env);
    } else {
      fail('Unknown operation.');
    }
  } catch (error) {
    console.error(`Error: ${error.message}`);
    process.exitCode = 1;
  }
}

if (require.main === module) main();

module.exports = { names, target, validate, sync };
