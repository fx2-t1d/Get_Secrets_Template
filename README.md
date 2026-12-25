# Secret sync controller template

This repository contains a reusable action and a manual workflow that copy six
signing secrets from a supported secret provider to a target GitHub repository,
then start a fresh target workflow. It is independent of the target
repository's upstream syncs: no change or patch to its existing build workflows
is required. The initial target supports `MFS_DEV`'s `validate_secrets.yml` and
`build_mfs.yml`.

## Create your private controller

1. On the public template repository, select **Use this template → Create a new
   repository**. Choose **Private** and create it under your account.
2. Complete the setup below in the new private repository, not the public
   template. Repository secrets, variables, environments, branch protections,
   App installations, and workflow permissions are not copied from the
   template.
3. Keep the public template free of your provider selection, references,
   credentials, and personal configuration. Do not commit credentials anywhere,
   even in a private repository.

A repository created from a template is an independent copy, not a Git fork:
it does not automatically receive template updates. Review changes in the
public template and deliberately apply them to your controller, then run its
tests and re-check security settings. Your target app fork is separate and
continues syncing upstream as usual.

**Plan requirement:** GitHub Free personal accounts cannot configure
environments in private repositories. GitHub Pro personal accounts and GitHub
Team organizations can configure private-repository environments. Check that
your plan supports both environment secrets and deployment branch restrictions
before storing the token. If it does not, do not move the token to an
unrestricted repository secret as a workaround; the branch isolation described
below would be lost. See
[GitHub's environment documentation](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).

## What exists

- Provider connectors for Bitwarden Secrets Manager and 1Password service
  accounts. Both feed the same sync implementation.
- A composite action (`action.yml`) and a central, manually dispatched workflow
  (`.github/workflows/sync-secrets.yml`). The action also works from another
  repository using a pinned commit, or by copying this action, `scripts/`,
  `package.json`, and `package-lock.json`.
- A check for required references and values, the GitHub secret size limit, and
  safe target arguments. Values are encrypted locally with the target's GitHub
  public key; only ciphertext is passed to `gh` on standard input. The script
  does not print `gh` output or put secret values in command arguments.
- Unit and simulated-process tests. They use fake credentials only.

## What does not exist yet

- No provider account, secrets, access token, GitHub App, App installation, or
  repository configuration is created by this code. Complete the setup below.
- No connector for other providers, automatic schedule, automatic upstream
  merge, or end-to-end live credential test is provided.
- No guarantee of provider anonymity: this is public code, and public workflow
  logs, visible step names, references, configuration and error messages may
  identify the provider. Repository variables are not secrets. Use a private
  controller repository if disclosure of provider choice is a concern.
- No automatic verification that the target workflow succeeds. Dispatch
  means GitHub accepted the request; check the target repository's Actions tab.

## Setup

1. In your chosen provider, store the six values `TEAMID`, `GH_PAT`,
   `FASTLANE_KEY_ID`, `FASTLANE_ISSUER_ID`, `FASTLANE_KEY`, and
   `MATCH_PASSWORD`. Store the GitHub App private key as a seventh value. The
   `GH_PAT` here is an existing build credential, not the token used by this
   action to write GitHub secrets. Prefer least privilege and an expiration
   where the build supports it.
2. Under GitHub **Settings → Developer settings → GitHub Apps**, register an
   App for this controller. Disable its webhook unless you independently need
   one, and choose a unique name. Give it repository **Secrets: read and
   write** and **Actions: read and write** permissions; metadata read is
   automatic. Generate a private key and store its complete contents in your
   provider. Install the App only on the target repositories. Record its
   client ID for step 5. See
   [Registering a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app)
   and [Installing a GitHub App](https://docs.github.com/en/apps/using-github-apps/installing-your-own-github-app).
   The
   action requests an installation token restricted to the selected target.
   The App can modify secrets and dispatch workflows on installed repositories:
   treat its private key as highly sensitive.
3. Give a Bitwarden machine account read access only to the necessary Secrets
   Manager project, or a 1Password service account access only to the
   necessary vault. Create its automation token. These are not interchangeable
   with ordinary password-manager sessions.
4. Protect the controller's `main` branch. In the controller repository's
   **Settings → Environments**, create `secret-sync` and restrict its deployment
   branches using **Selected branches and tags**, with a branch rule for
   `main` only. If supported by your GitHub plan,
   configure required reviewers as an additional safeguard. Verify the branch
   restriction is active **before** adding the token: GitHub can automatically
   create an unprotected environment when a workflow references a missing one.
   Store `SECRET_PROVIDER_TOKEN` as a secret **inside that environment**, not
   as a repository or organization secret. Remove any repository or organization
   secret of that name that is accessible to this controller. Otherwise a
   modified workflow could bypass the environment restriction. Do not paste
   the token, signing values, or GitHub App private key into code, logs, or issues.
5. In **Settings → Secrets and variables → Actions**, add these repository
   **variables** (not secrets):

   | Variable | Value |
   | --- | --- |
   | `SECRET_PROVIDER` | `bitwarden` or `1password` |
   | `SECRET_SYNC_APP_CLIENT_ID` | GitHub App client ID |
   | `SECRET_REF_TEAMID` | Provider reference for `TEAMID` |
   | `SECRET_REF_GH_PAT` | Provider reference for `GH_PAT` |
   | `SECRET_REF_FASTLANE_KEY_ID` | Provider reference for `FASTLANE_KEY_ID` |
   | `SECRET_REF_FASTLANE_ISSUER_ID` | Provider reference for `FASTLANE_ISSUER_ID` |
   | `SECRET_REF_FASTLANE_KEY` | Provider reference for `FASTLANE_KEY` |
   | `SECRET_REF_MATCH_PASSWORD` | Provider reference for `MATCH_PASSWORD` |
   | `SECRET_REF_APP_PRIVATE_KEY` | Provider reference for the App private key |

   For Bitwarden, each reference is a distinct Secrets Manager UUID. Set
   `SECRET_BITWARDEN_REGION` to `us` (default) or `eu`; for self-hosting set
   `SECRET_BITWARDEN_BASE_URL` to the HTTPS vault base URL. For 1Password, each
   reference is a distinct `op://vault/item/field` reference. References are
   identifiers, not the values themselves, but may disclose provider choice or
   organizational details.
6. From the controller's Actions tab, run **Sync secrets and run target
   workflow**, choosing a target repository, trusted branch, and workflow
   filename. The selected workflow must support `workflow_dispatch` and exist
   on the selected branch. For `MFS_DEV`, choose `validate_secrets.yml` to
   validate the signing configuration or `build_mfs.yml` to build and upload to
   TestFlight after the secrets are synced. Check the target Actions tab for the
   result. Other repositories with the same six secret names can use the same
   controller and provider token.

The supplied controller workflow permits only its `main` branch and uses the
`secret-sync` environment. The workflow's branch check is defense in depth,
not a substitute for the environment's branch restrictions: a modified
workflow on another branch could remove that check. If changing the
controller's default branch or copying the workflow, update both its check and
the environment restrictions. The composite action does not itself enforce
these protections; every caller must use an appropriately protected environment.

The manual controller accepts a target workflow filename; callers of the
composite action can also set `workflow` directly. For a different set of
secret names, code changes are currently required. Protect the controller's
default branch, pin external actions, and only run trusted controller and
target branches. A person able to change a trusted workflow can deliberately
exfiltrate secrets.

## Sync and failure behavior

GitHub reads repository secrets when a run is queued. Sync completes **before**
the target workflow is dispatched, so that run gets the new values.
Already queued or running builds keep their previous snapshot. Other workflows
can still be run independently; after rotation, sync before starting them.

GitHub updates repository secrets one at a time, not as a transaction. If an
update fails, some secrets may already have changed; the action stops without
starting the target workflow. Correct the problem and rerun. If dispatch fails
after the writes, rerun or start the target workflow manually after checking
the cause.
The supplied workflow serializes runs for the same target within one controller;
it cannot prevent a different controller or a human from modifying the target
secrets at the same time.

The provider values also exist as GitHub repository secrets after syncing.
GitHub masks registered secrets in logs, but masking is not a security
boundary, particularly for transformed or multiline data. Do not enable
unnecessary debug logging, print secrets, upload them as artifacts, or run
untrusted actions in a privileged job. The supplied controller requests a
GitHub-hosted `ubuntu-latest` runner; if you change it to a self-hosted runner,
the runner host and any processes on it must be trusted with all these secrets.
The target workflow may use a different runner and has its own trust
requirements. For example, `MFS_DEV` builds use its self-hosted Mac runner,
while this controller remains on GitHub-hosted Ubuntu. The token can access
all secrets allowed to its provider identity; use separate, limited identities
when appropriate.

## Testing

Run `npm ci --ignore-scripts` and `npm test` with Node.js. The tests mock GitHub calls;
they do not prove access to a real provider or GitHub App. Before using real
credentials, review the workflow, pinned dependencies, access controls, and
logs, then test with dedicated non-production credentials and a disposable
target repository.
