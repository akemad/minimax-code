import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { createAuthNamespace, OAuthAccountCooldownStore, type OAuthClient } from '@mavis/oauth-core';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  createMcodeSharedAuthSession,
  listMcodeOAuthAccountNames,
  listMcodeOAuthBackups,
} from '../../src/runtime/auth-session.js';

const roots: string[] = [];

afterEach(async () => {
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

describe('createMcodeSharedAuthSession', () => {
  it('persists and reuses a plaintext credential without a passphrase provider', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'mcode-tui-auth-session-'));
    roots.push(dataDir);
    const namespace = createAuthNamespace({ dataDir, buildEnv: 'test', region: 'en' });
    const unused = vi.fn(async () => {
      throw new Error('OAuth network should not be used for a valid stored credential');
    });
    const oauthClient: OAuthClient = {
      startDeviceAuthorization: vi.fn(async () => ({
        deviceCode: 'device-secret',
        codeVerifier: 'pkce-secret',
        userCode: 'ABCD-EFGH',
        verificationUri: 'https://account.example.test/device',
        expiresInSec: 300,
        intervalSec: 1,
      })),
      pollDeviceToken: vi.fn(async () => ({
        accessToken: 'shared-access-token',
        refreshToken: 'shared-refresh-token',
        tokenType: 'Bearer',
        scopes: ['agent.default'],
        audience: 'agent-backend',
        expiresInSec: 3_600,
      })),
      refreshToken: unused,
      revokeToken: unused,
    };
    const session = createMcodeSharedAuthSession({
      dataDir,
      region: 'en',
      buildEnv: 'test',
      oauthClient,
    });

    await expect(session.login()).resolves.toMatchObject({
      status: 'authenticated',
      generation: 1,
    });
    const raw = await readFile(namespace.credentialPath, 'utf8');
    expect(raw).toContain('shared-access-token');
    expect(raw).toContain('shared-refresh-token');

    const restored = createMcodeSharedAuthSession({
      dataDir,
      region: 'en',
      buildEnv: 'test',
      oauthClient: {
        startDeviceAuthorization: unused,
        pollDeviceToken: unused,
        refreshToken: unused,
        revokeToken: unused,
      },
    });
    await expect(
      restored.getAccessToken({ requiredScopes: ['agent.default'], minValidityMs: 30_000 }),
    ).resolves.toMatchObject({ accessToken: 'shared-access-token', generation: 1 });
    expect(unused).not.toHaveBeenCalled();
  });
});

it('keeps named OAuth grants separate from the primary login and other regions', async () => {
  const dataDir = await mkdtemp(join(tmpdir(), 'mcode-tui-auth-accounts-'));
  roots.push(dataDir);
  const scope = { dataDir, region: 'en', buildEnv: 'test' } as const;
  const revoked = vi.fn(async (_token: string) => undefined);
  const unused = vi.fn(async () => { throw new Error('Refresh should not be needed'); });
  const session = (account?: string) =>
    createMcodeSharedAuthSession({
      ...scope,
      ...(account === undefined ? {} : { account }),
      oauthClient: {
        startDeviceAuthorization: async () => ({
          deviceCode: 'test-device',
          codeVerifier: 'test-verifier',
          userCode: 'ABCD-EFGH',
          verificationUri: 'https://account.example.test/device',
          expiresInSec: 300,
          intervalSec: 1,
        }),
        pollDeviceToken: async () => ({
          accessToken: `test-access-${account ?? 'main'}`,
          refreshToken: `test-refresh-${account ?? 'main'}`,
          tokenType: 'Bearer',
          scopes: ['agent.default'],
          audience: 'agent-backend',
          expiresInSec: 3600,
        }),
        refreshToken: unused,
        revokeToken: revoked,
      },
    });
  const primary = session();
  const work = session('work');
  const studio = session('studio');
  await Promise.all([primary.login(), work.login(), studio.login()]);

  const backups = await listMcodeOAuthBackups(scope);
  expect(backups.map(({ id }) => id)).toEqual(['studio', 'work']);
  await expect(backups[0]?.getAccessToken()).resolves.toBe('test-access-studio');
  await expect(backups[1]?.getAccessToken()).resolves.toBe('test-access-work');
  await expect(listMcodeOAuthAccountNames({ ...scope, region: 'cn' })).resolves.toEqual([]);
  expect(() => session('../work')).toThrow('account name');

  await work.logout({ revoke: true });
  expect(revoked).toHaveBeenCalledExactlyOnceWith('test-refresh-work');
  await expect(backups[1]?.getAccessToken()).resolves.toBeUndefined();
  await expect(backups[0]?.getAccessToken()).resolves.toBe('test-access-studio');
  await expect(
    primary.getAccessToken({ requiredScopes: ['agent.default'], minValidityMs: 30_000 }),
  ).resolves.toMatchObject({ accessToken: 'test-access-main' });
  expect(unused).not.toHaveBeenCalled();
});

it('merges quota reset times across writers and keeps regions independent', async () => {
  const dataDir = await mkdtemp(join(tmpdir(), 'mcode-quota-cooldowns-'));
  roots.push(dataDir);
  const scope = { dataDir, region: 'en', buildEnv: 'test' } as const;
  const namespace = createAuthNamespace(scope);
  const until = Date.now() + 60_000;
  const a = new OAuthAccountCooldownStore(namespace);
  const b = new OAuthAccountCooldownStore(namespace);
  await Promise.all([
    a.record(new Map([['backup:one', until], ['backup:two', until]])),
    b.record(new Map([['backup:one', until + 10_000], ['backup:three', until]])),
  ]);
  const restored = new OAuthAccountCooldownStore(namespace);
  expect(await restored.read()).toEqual(new Map([
    ['backup:one', until + 10_000],
    ['backup:two', until],
    ['backup:three', until],
  ]));
  const otherRegion = new OAuthAccountCooldownStore(createAuthNamespace({ ...scope, region: 'cn' }));
  expect(await otherRegion.read()).toEqual(new Map());
  await a.clear('backup:one');
  expect((await restored.read()).has('backup:one')).toBe(false);
});
