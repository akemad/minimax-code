import type { StreamFn } from '@earendil-works/pi-agent-core';
import type {
  LLMCallFailure,
  LLMCallLease,
  LLMCallLifecycle,
  LLMCallRetryDecision,
} from '@mavis/agent-core/pi-turn-runner';

import { normalizeLLMError, toLLMMetricErrorKind } from '@mavis/shared/llm-error-classifier';
import { FAILOVER_DEFAULT_COOLDOWN_MS, failureEvidence, resetsAtMs } from '../byok-keys/failure-rules.js';
import type { ManagedOAuthAccounts } from '../contracts.js';

interface FailoverOptions {
  readonly accounts: ManagedOAuthAccounts;
  readonly primaryId: string;
  readonly isCurrentLogin: () => boolean;
  readonly origin: string;
  readonly fetch: typeof fetch;
}

interface SelectedAccount {
  readonly id: string;
  readonly fetch?: typeof fetch;
}

/** Scoped to one model resolver and shared by its requests. */
export class ManagedOAuthFailover {
  private readonly restUntil = new Map<string, number>();

  lifecycle(options: FailoverOptions): LLMCallLifecycle {
    return {
      open: async ({ signal }) => {
        const stored = await options.accounts.cooldowns?.read().catch(() => undefined);
        const lease = new ManagedOAuthLease(options, this.restUntil, stored, signal);
        await lease.selectAccount();
        return lease;
      },
    };
  }
}

class ManagedOAuthLease implements LLMCallLease {
  private current: SelectedAccount | undefined;
  private consideredPrimary = false;
  private backupIndex = 0;
  private readonly changedCooldowns = new Map<string, number>();

  constructor(
    private readonly options: FailoverOptions,
    private readonly restUntil: Map<string, number>,
    private readonly storedCooldowns: ReadonlyMap<string, number> | undefined,
    readonly signal: AbortSignal,
  ) {}

  async selectAccount(): Promise<void> {
    this.current = await this.nextAccount();
    if (!this.current) {
      throw new Error('MiniMax Token Plan credits exhausted or quota reached for all available OAuth accounts.');
    }
  }

  wrapAttempt(inner: StreamFn): StreamFn {
    return (model, context, options) => {
      this.signal.throwIfAborted();
      this.assertCurrentLogin();
      const fetch = this.current?.fetch;
      return inner(model, context, fetch ? { ...options, fetch } : options);
    };
  }

  async classifyFailure(failure: LLMCallFailure): Promise<LLMCallRetryDecision | undefined> {
    const kind = failure.errorKind ?? toLLMMetricErrorKind(normalizeLLMError({
      raw: failure.thrown,
      errorMessage: failure.final?.errorMessage,
      statusCode: failure.response?.status,
    }).facts);
    if (!this.current || (kind !== 'credits_exhausted' && kind !== 'usage_limit')) return undefined;
    const now = Date.now();
    const cooldown = kind === 'credits_exhausted'
      ? FAILOVER_DEFAULT_COOLDOWN_MS.credit
      : FAILOVER_DEFAULT_COOLDOWN_MS.quota;
    const until = resetsAtMs(failureEvidence(failure), now) ?? now + cooldown;
    const id = this.current.id;
    const latest = Math.max(until, this.restUntil.get(id) ?? 0);
    this.restUntil.set(id, latest);
    this.changedCooldowns.set(id, latest);
    const next = await this.nextAccount();
    if (!next) return { kind: 'terminal', errorKind: kind };
    this.current = next;
    return { kind: 'retry', errorKind: kind, credentialFailover: true };
  }

  async close(): Promise<void> {
    const store = this.options.accounts.cooldowns;
    if (!store || this.changedCooldowns.size === 0) return;
    try {
      await store.record(this.changedCooldowns);
    } catch {
      return; // Keep unpublished cooldowns available to this process.
    }
    for (const [id, until] of this.changedCooldowns) {
      if (this.restUntil.get(id) === until) this.restUntil.delete(id);
    }
  }

  private async nextAccount(): Promise<SelectedAccount | undefined> {
    this.signal.throwIfAborted();
    this.assertCurrentLogin();
    if (!this.consideredPrimary) {
      this.consideredPrimary = true;
      const primary = `primary:${this.options.primaryId}`;
      if (this.available(primary)) return { id: primary };
    }
    const accounts = this.options.accounts.backups;
    while (this.backupIndex < accounts.length) {
      const account = accounts[this.backupIndex++]!;
      const id = `backup:${account.id}`;
      if (!this.available(id)) continue;
      const token = await account.getAccessToken().catch(() => undefined);
      this.signal.throwIfAborted();
      this.assertCurrentLogin();
      if (token && this.available(id)) return { id, fetch: this.authorize(token) };
    }
    return undefined;
  }

  private available(id: string): boolean {
    const now = Date.now();
    const until = this.restUntil.get(id);
    if (until !== undefined && until <= now) this.restUntil.delete(id);
    return !this.restUntil.has(id) && (this.storedCooldowns?.get(id) ?? 0) <= now;
  }

  private assertCurrentLogin(): void {
    if (!this.options.isCurrentLogin()) {
      throw new Error('MiniMax authentication session changed. Retry with the current account.');
    }
  }

  private authorize(token: string): typeof fetch {
    return async (request, init) => {
      this.signal.throwIfAborted();
      this.assertCurrentLogin();
      const url = new URL(request instanceof Request ? request.url : request);
      if (url.origin !== this.options.origin || url.username || url.password) {
        throw new Error('MiniMax OAuth backup accounts require a trusted model endpoint.');
      }
      const headers = new Headers(request instanceof Request ? request.headers : undefined);
      new Headers(init?.headers).forEach((value, name) => headers.set(name, value));
      headers.set('Authorization', `Bearer ${token}`);
      return this.options.fetch(request, { ...init, headers, redirect: 'error' });
    };
  }
}
