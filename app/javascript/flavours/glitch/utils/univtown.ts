import type { ApiUnivtownUniversityJSON } from '@/flavours/glitch/api_types/univtown';
import { decodeIDNA } from '@/flavours/glitch/utils/links';

export type AccountDomainDisplayMode =
  | 'university_short_name'
  | 'instance_name'
  | 'domain';

export interface ResolvedAccountDomain {
  label: string;
  kind: AccountDomainDisplayMode;
  domain: string;
  university?: ApiUnivtownUniversityJSON;
}

export interface ParsedAccountHandle {
  username: string;
  domain?: string;
  resolvedDomain?: ResolvedAccountDomain;
}

export const DEFAULT_ACCOUNT_DOMAIN_DISPLAY: AccountDomainDisplayMode =
  'university_short_name';

export function normalizeAccountDomainDisplayMode(
  value: unknown,
): AccountDomainDisplayMode {
  if (
    value === 'university_short_name' ||
    value === 'instance_name' ||
    value === 'domain'
  ) {
    return value;
  }
  return DEFAULT_ACCOUNT_DOMAIN_DISPLAY;
}

export function normalizeHostKey(host: string): string {
  return host.trim().toLowerCase();
}

export function safeDecodeIDNAHost(host: string): string {
  try {
    return decodeIDNA(host).toLowerCase();
  } catch {
    return host;
  }
}

export function lookupUniversityByHost(
  host: string,
  universitiesByHost: Record<string, ApiUnivtownUniversityJSON>,
): ApiUnivtownUniversityJSON | undefined {
  const normalized = normalizeHostKey(host);
  if (!normalized) {
    return undefined;
  }

  return (
    universitiesByHost[normalized] ??
    universitiesByHost[safeDecodeIDNAHost(normalized)]
  );
}

export function resolveAccountDomain(
  domain: string,
  universitiesByHost: Record<string, ApiUnivtownUniversityJSON>,
  mode: AccountDomainDisplayMode = DEFAULT_ACCOUNT_DOMAIN_DISPLAY,
): ResolvedAccountDomain {
  if (!domain || mode === 'domain') {
    return { label: domain, kind: 'domain', domain };
  }

  const entry = lookupUniversityByHost(domain, universitiesByHost);
  if (!entry) {
    return { label: domain, kind: 'domain', domain };
  }

  const shortName = entry.university_short_name?.trim() ?? '';
  const instanceName = entry.instance_name.trim();

  if (mode === 'instance_name') {
    if (instanceName) {
      return {
        label: instanceName,
        kind: 'instance_name',
        domain,
        university: entry,
      };
    }
    return { label: domain, kind: 'domain', domain, university: entry };
  }

  if (shortName) {
    return {
      label: shortName,
      kind: 'university_short_name',
      domain,
      university: entry,
    };
  }

  if (instanceName) {
    return {
      label: instanceName,
      kind: 'instance_name',
      domain,
      university: entry,
    };
  }

  return { label: domain, kind: 'domain', domain, university: entry };
}

export function parseAccountHandle(
  acct: string,
  universitiesByHost: Record<string, ApiUnivtownUniversityJSON>,
  mode: AccountDomainDisplayMode = DEFAULT_ACCOUNT_DOMAIN_DISPLAY,
  localDomain?: string,
): ParsedAccountHandle {
  const atIndex = acct.indexOf('@');
  if (atIndex !== -1) {
    const username = acct.slice(0, atIndex);
    const host = acct.slice(atIndex + 1);
    return {
      username,
      domain: host,
      resolvedDomain: resolveAccountDomain(host, universitiesByHost, mode),
    };
  }

  if (localDomain) {
    return {
      username: acct,
      domain: localDomain,
      resolvedDomain: resolveAccountDomain(
        localDomain,
        universitiesByHost,
        mode,
      ),
    };
  }

  return { username: acct };
}
