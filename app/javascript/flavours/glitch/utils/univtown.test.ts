import type { ApiUnivtownUniversityJSON } from '@/flavours/glitch/api_types/univtown';

import {
  DEFAULT_ACCOUNT_DOMAIN_DISPLAY,
  normalizeAccountDomainDisplayMode,
  parseAccountHandle,
  resolveAccountDomain,
} from './univtown';

const byHost: Record<string, ApiUnivtownUniversityJSON> = {
  'uestc.social': {
    host: 'uestc.social',
    instance_name: '成电河畔',
    instance_type: 'mastodon',
    features: {},
    university_name: '电子科技大学',
    university_short_name: '成电',
    instance_logo_url: '',
    university_logo_url: '',
  },
  'noshort.example.edu': {
    host: 'noshort.example.edu',
    instance_name: '示例高校站',
    instance_type: 'mastodon',
    features: {},
    university_name: '示例大学',
    university_short_name: '   ',
    instance_logo_url: '',
    university_logo_url: '',
  },
  'onlydomain.example.edu': {
    host: 'onlydomain.example.edu',
    instance_name: ' ',
    instance_type: 'mastodon',
    features: {},
    university_name: '某大学',
    instance_logo_url: '',
    university_logo_url: '',
  },
  'xn--6qq79v.example': {
    host: 'xn--6qq79v.example',
    instance_name: '你好站',
    instance_type: 'mastodon',
    features: {},
    university_name: '你好大学',
    university_short_name: '你好',
    instance_logo_url: '',
    university_logo_url: '',
  },
  '你好.example': {
    host: 'xn--6qq79v.example',
    instance_name: '你好站',
    instance_type: 'mastodon',
    features: {},
    university_name: '你好大学',
    university_short_name: '你好',
    instance_logo_url: '',
    university_logo_url: '',
  },
};

describe('univtown domain display utilities', () => {
  test('normalizeAccountDomainDisplayMode defaults invalid values', () => {
    expect(normalizeAccountDomainDisplayMode(undefined)).toBe(
      DEFAULT_ACCOUNT_DOMAIN_DISPLAY,
    );
    expect(normalizeAccountDomainDisplayMode('unknown')).toBe(
      'university_short_name',
    );
    expect(normalizeAccountDomainDisplayMode('instance_name')).toBe(
      'instance_name',
    );
    expect(normalizeAccountDomainDisplayMode('domain')).toBe('domain');
  });

  test('resolveAccountDomain follows university_short_name -> instance_name -> domain fallback with kind metadata', () => {
    expect(
      resolveAccountDomain('uestc.social', byHost, 'university_short_name'),
    ).toMatchObject({
      label: '成电',
      kind: 'university_short_name',
      domain: 'uestc.social',
    });

    expect(
      resolveAccountDomain(
        'noshort.example.edu',
        byHost,
        'university_short_name',
      ),
    ).toMatchObject({
      label: '示例高校站',
      kind: 'instance_name',
      domain: 'noshort.example.edu',
    });

    expect(
      resolveAccountDomain(
        'onlydomain.example.edu',
        byHost,
        'university_short_name',
      ),
    ).toMatchObject({
      label: 'onlydomain.example.edu',
      kind: 'domain',
      domain: 'onlydomain.example.edu',
    });

    expect(
      resolveAccountDomain('mastodon.social', byHost, 'university_short_name'),
    ).toEqual({
      label: 'mastodon.social',
      kind: 'domain',
      domain: 'mastodon.social',
    });
  });

  test('resolveAccountDomain handles instance_name and domain modes', () => {
    expect(
      resolveAccountDomain('uestc.social', byHost, 'instance_name').label,
    ).toBe('成电河畔');
    expect(
      resolveAccountDomain('onlydomain.example.edu', byHost, 'instance_name'),
    ).toMatchObject({
      label: 'onlydomain.example.edu',
      kind: 'domain',
    });

    expect(resolveAccountDomain('uestc.social', byHost, 'domain')).toEqual({
      label: 'uestc.social',
      kind: 'domain',
      domain: 'uestc.social',
    });
  });

  test('resolveAccountDomain matches hosts case-insensitively, via IDNA, and tolerates malformed punycode', () => {
    expect(
      resolveAccountDomain('UESTC.Social', byHost, 'university_short_name')
        .label,
    ).toBe('成电');

    expect(
      resolveAccountDomain('你好.example', byHost, 'university_short_name')
        .label,
    ).toBe('你好');

    expect(
      resolveAccountDomain(
        'xn--invalid_punycode.example',
        byHost,
        'university_short_name',
      ).label,
    ).toBe('xn--invalid_punycode.example');
  });

  test('parseAccountHandle splits username and resolvedDomain for remote and local accounts', () => {
    expect(
      parseAccountHandle('alice@uestc.social', byHost, 'university_short_name'),
    ).toMatchObject({
      username: 'alice',
      domain: 'uestc.social',
      resolvedDomain: {
        label: '成电',
        kind: 'university_short_name',
        domain: 'uestc.social',
      },
    });

    expect(parseAccountHandle('bob', byHost, 'university_short_name')).toEqual({
      username: 'bob',
    });

    expect(
      parseAccountHandle(
        'bob',
        byHost,
        'university_short_name',
        'uestc.social',
      ),
    ).toMatchObject({
      username: 'bob',
      domain: 'uestc.social',
      resolvedDomain: {
        label: '成电',
        kind: 'university_short_name',
        domain: 'uestc.social',
      },
    });
  });
});
