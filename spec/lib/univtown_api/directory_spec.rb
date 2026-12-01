# frozen_string_literal: true

require 'rails_helper'

RSpec.describe UnivtownApi::Directory do
  around do |example|
    original = Rails.configuration.x.mastodon.univtown_api
    Rails.configuration.x.mastodon.univtown_api = { base_url: 'https://api.univ.town' }
    Rails.cache.delete(described_class::CACHE_KEY)
    Rails.cache.delete(described_class::STALE_CACHE_KEY)
    Rails.cache.delete(described_class::LOCK_KEY)
    example.run
  ensure
    Rails.configuration.x.mastodon.univtown_api = original
    Rails.cache.delete(described_class::CACHE_KEY)
    Rails.cache.delete(described_class::STALE_CACHE_KEY)
    Rails.cache.delete(described_class::LOCK_KEY)
  end

  let(:upstream_payload) do
    {
      'universities' => [
        {
          'host' => ' UESTC.Social ',
          'instance_name' => '成电河畔',
          'instance_type' => 'mastodon',
          'features' => { 'anon' => true },
          'university_name' => '电子科技大学',
          'university_short_name' => '成电',
          'instance_logo_url' => 'https://cdn.univ.town/uestc-inst.png',
          'university_logo_url' => 'https://cdn.univ.town/uestc-uni.png',
        },
        {
          'host' => 'thu.social',
          'instance_name' => '清华站',
          'instance_type' => 'mastodon',
          'features' => {},
          'university_name' => '清华大学',
          'instance_logo_url' => '',
          'university_logo_url' => '',
        },
      ],
    }
  end

  describe '.universities and .fetch' do
    it 'fetches, normalizes, and caches university entries' do
      request_stub = stub_request(:get, 'https://api.univ.town/api/v1/universities')
        .to_return(status: 200, body: upstream_payload.to_json)

      result = described_class.fetch

      expect(result.degraded).to be(false)
      expect(result.universities).to eq([
                                          {
                                            'host' => 'uestc.social',
                                            'instance_name' => '成电河畔',
                                            'instance_type' => 'mastodon',
                                            'features' => { 'anon' => true },
                                            'university_name' => '电子科技大学',
                                            'university_short_name' => '成电',
                                            'instance_logo_url' => 'https://cdn.univ.town/uestc-inst.png',
                                            'university_logo_url' => 'https://cdn.univ.town/uestc-uni.png',
                                          },
                                          {
                                            'host' => 'thu.social',
                                            'instance_name' => '清华站',
                                            'instance_type' => 'mastodon',
                                            'features' => {},
                                            'university_name' => '清华大学',
                                            'university_short_name' => '',
                                            'instance_logo_url' => '',
                                            'university_logo_url' => '',
                                          },
                                        ])

      expect(described_class.universities).to eq(result.universities)
      expect(request_stub).to have_been_requested.once
    end

    it 'falls back to stale cache, marks degraded, and writes short backoff cache on upstream failure' do
      stale_entries = [
        {
          'host' => 'uestc.social',
          'instance_name' => '成电河畔',
          'instance_type' => 'mastodon',
          'features' => {},
          'university_name' => '电子科技大学',
          'university_short_name' => '成电',
          'instance_logo_url' => '',
          'university_logo_url' => '',
        },
      ]
      Rails.cache.write(described_class::STALE_CACHE_KEY, stale_entries.to_json, expires_in: 1.hour, raw: true)

      request_stub = stub_request(:get, 'https://api.univ.town/api/v1/universities')
        .to_return(status: 503, body: 'unavailable')

      first_result = described_class.fetch
      expect(first_result.universities).to eq(stale_entries)
      expect(first_result.degraded).to be(true)

      second_result = described_class.fetch
      expect(second_result.universities).to eq(stale_entries)
      expect(second_result.degraded).to be(true)
      expect(request_stub).to have_been_requested.once
    end

    it 'avoids duplicate upstream requests while refresh lock is held' do
      stale_entries = [
        {
          'host' => 'uestc.social',
          'instance_name' => '成电河畔',
          'instance_type' => 'mastodon',
          'features' => {},
          'university_name' => '电子科技大学',
          'university_short_name' => '成电',
          'instance_logo_url' => '',
          'university_logo_url' => '',
        },
      ]
      Rails.cache.write(described_class::STALE_CACHE_KEY, stale_entries.to_json, expires_in: 1.hour, raw: true)
      Rails.cache.write(described_class::LOCK_KEY, '1', expires_in: 15.seconds, raw: true)

      request_stub = stub_request(:get, 'https://api.univ.town/api/v1/universities')
        .to_return(status: 200, body: upstream_payload.to_json)

      result = described_class.fetch

      expect(result.universities).to eq(stale_entries)
      expect(result.degraded).to be(true)
      expect(request_stub).to_not have_been_requested
    end

    it 'returns empty array when UnivtownApi is unconfigured' do
      Rails.configuration.x.mastodon.univtown_api = { base_url: nil }

      result = described_class.fetch
      expect(result.universities).to eq([])
      expect(result.degraded).to be(false)
    end
  end
end
