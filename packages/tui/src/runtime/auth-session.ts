import { readdir } from 'node:fs/promises';
import { join } from 'node:path';
import type { MavisBuildEnv, MavisRegion } from '@mavis/config';
import {
  createAuthNamespace,
  createCredentialStore,
  HttpOAuthClient,
  migrateLegacyAuthNamespace,
  OAuthAccountCooldownStore,
  MCODE_OAUTH_SCOPES,
  requiresInteractiveLogin,
  resolveMCodeOAuthEndpointConfig,
  MCodeOAuthCore,
  type HttpOAuthClientOptions,
  type OAuthClient,
} from '@mavis/oauth-core';

export interface CreateMcodeSharedAuthSessionOptions {
  dataDir: string;
  region: MavisRegion;
  buildEnv: MavisBuildEnv;
  account?: string;
  oauthClient?: OAuthClient;
  oauthEndpoints?: Pick<
    HttpOAuthClientOptions,
    'deviceAuthorizationEndpoint' | 'tokenEndpoint' | 'revocationEndpoint'
  >;
}

export function createMcodeSharedAuthSession(
  options: CreateMcodeSharedAuthSessionOptions,
): MCodeOAuthCore {
  const namespace = createAuthNamespace(options);
  if (options.account !== undefined) {
    if (!isBackupAccountName(options.account)) {
      throw new Error('Use 1–64 lowercase letters, digits, or hyphens for the account name. Start with a letter or digit and reserve primary for the main login.');
    }
    const namespaceHome = join(namespace.namespaceHome, 'accounts', `account-${options.account}`);
    namespace.namespaceHome = namespaceHome;
    namespace.lockPath = join(namespaceHome, 'auth.lock');
    namespace.statePath = join(namespaceHome, 'auth-state.json');
    namespace.credentialPath = join(namespaceHome, 'auth.json');
    namespace.credentialKey.account += `:${options.account}`;
  }
  const oauthClient = options.oauthClient ?? createHttpOAuthClient(options.oauthEndpoints);
  const credentialStore = createCredentialStore({
    authHome: namespace.namespaceHome,
    root: namespace.authHome,
  });
  return new MCodeOAuthCore({
    namespace,
    oauthClient,
    credentialStore,
    ...(options.account === undefined
      ? { initialize: () => migrateLegacyAuthNamespace(namespace) }
      : {}),
  });
}

function createHttpOAuthClient(
  endpoints: CreateMcodeSharedAuthSessionOptions['oauthEndpoints'],
): HttpOAuthClient {
  if (!endpoints) {
    throw new TypeError(
      'Shared MCode OAuth requires explicit device authorization, token, and revocation endpoints.',
    );
  }
  return new HttpOAuthClient(endpoints);
}

export function isBackupAccountName(name: string): boolean {
  return /^[a-z0-9][a-z0-9-]{0,63}$/u.test(name) && name !== 'primary';
}

type AuthProfile = Pick<CreateMcodeSharedAuthSessionOptions, 'dataDir' | 'region' | 'buildEnv'>;

export async function listMcodeOAuthAccountNames(profile: AuthProfile): Promise<string[]> {
  const { namespaceHome } = createAuthNamespace(profile);
  try {
    const dirs = await readdir(join(namespaceHome, 'accounts'), { withFileTypes: true });
    return dirs
      .filter((dir) => dir.isDirectory() && dir.name.startsWith('account-'))
      .map((dir) => dir.name.slice('account-'.length))
      .filter(isBackupAccountName)
      .sort();
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw error;
  }
}

export function createMcodeOAuthBackupSession(profile: AuthProfile, name: string): MCodeOAuthCore {
  return createMcodeSharedAuthSession({
    ...profile,
    account: name,
    oauthEndpoints: resolveMCodeOAuthEndpointConfig(process.env, profile),
  });
}

export function createMcodeOAuthCooldownStore(profile: AuthProfile): OAuthAccountCooldownStore {
  return new OAuthAccountCooldownStore(createAuthNamespace(profile));
}

export async function listMcodeOAuthBackups(profile: AuthProfile) {
  return (await listMcodeOAuthAccountNames(profile)).map((id) => ({
    id,
    getAccessToken: async () => {
      try {
        const lease = await createMcodeOAuthBackupSession(profile, id).getAccessToken({
          requiredScopes: [...MCODE_OAUTH_SCOPES],
          minValidityMs: 60_000,
        });
        return lease.accessToken;
      } catch (error) {
        if (requiresInteractiveLogin(error)) return undefined;
        throw error;
      }
    },
  }));
}

export async function loadMcodeManagedOAuthAccounts(profile: AuthProfile) {
  return {
    backups: await listMcodeOAuthBackups(profile),
    cooldowns: createMcodeOAuthCooldownStore(profile),
  };
}
