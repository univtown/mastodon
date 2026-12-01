import { fetchUnivtownUniversities, univtown } from './univtown';

describe('univtown slice', () => {
  test('handles initial state and fetchUnivtownUniversities lifecycle', () => {
    const initial = univtown(undefined, { type: '@@INIT' });
    expect(initial.universities).toEqual({
      byHost: {},
      loading: false,
      loaded: false,
    });

    const pending = univtown(
      initial,
      fetchUnivtownUniversities.pending('req-1', undefined),
    );
    expect(pending.universities.loading).toBe(true);
    expect(pending.universities.loaded).toBe(false);

    const payload = [
      {
        host: ' UESTC.Social ',
        instance_name: '成电河畔',
        instance_type: 'mastodon',
        features: {},
        university_name: '电子科技大学',
        university_short_name: '成电',
        instance_logo_url: '',
        university_logo_url: '',
      },
      {
        host: 'xn--6qq79v.example',
        instance_name: '你好站',
        instance_type: 'mastodon',
        features: {},
        university_name: '你好大学',
        instance_logo_url: '',
        university_logo_url: '',
      },
    ];

    const fulfilled = univtown(
      pending,
      fetchUnivtownUniversities.fulfilled(payload, 'req-1', undefined),
    );
    expect(fulfilled.universities.loading).toBe(false);
    expect(fulfilled.universities.loaded).toBe(true);
    expect(fulfilled.universities.byHost['uestc.social']).toEqual(payload[0]);
    expect(fulfilled.universities.byHost['xn--6qq79v.example']).toEqual(
      payload[1],
    );
    expect(fulfilled.universities.byHost['你好.example']).toEqual(payload[1]);

    const emptyFulfilled = univtown(
      pending,
      fetchUnivtownUniversities.fulfilled([], 'req-empty', undefined),
    );
    expect(emptyFulfilled.universities.loading).toBe(false);
    expect(emptyFulfilled.universities.loaded).toBe(false);
    expect(emptyFulfilled.universities.byHost).toEqual({});

    const rejected = univtown(
      pending,
      fetchUnivtownUniversities.rejected(
        new Error('network'),
        'req-2',
        undefined,
      ),
    );
    expect(rejected.universities.loading).toBe(false);
    expect(rejected.universities.loaded).toBe(false);
  });
});
