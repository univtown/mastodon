# frozen_string_literal: true

module UnivtownApi
  module Directory
    ENDPOINT_PATH = '/api/v1/universities'
    CACHE_KEY = 'univtown_api:universities:v1'
    STALE_CACHE_KEY = 'univtown_api:universities:v1:stale'
    LOCK_KEY = 'univtown_api:universities:v1:lock'
    CACHE_TTL = 15.minutes
    STALE_CACHE_TTL = 24.hours
    FAILURE_BACKOFF_TTL = 1.minute
    LOCK_TTL = 15.seconds

    Result = Data.define(:universities, :degraded)

    def self.universities
      fetch.universities
    end

    def self.fetch
      return Result.new(universities: [], degraded: false) unless UnivtownApi.configured?

      cached = read_cached_result
      return cached unless cached.nil?

      lock_written = Rails.cache.write(LOCK_KEY, '1', unless_exist: true, expires_in: LOCK_TTL, raw: true)
      return Result.new(universities: read_cached_universities(STALE_CACHE_KEY) || [], degraded: true) if lock_written == false

      begin
        payload = UnivtownApi.fetch_json(ENDPOINT_PATH)
        if payload.is_a?(Hash) && payload['universities'].is_a?(Array)
          entries = payload['universities'].filter_map { |entry| normalize_entry(entry) }
          Rails.cache.write(
            CACHE_KEY,
            { 'universities' => entries, 'degraded' => false }.to_json,
            expires_in: CACHE_TTL,
            raw: true
          )
          Rails.cache.write(STALE_CACHE_KEY, entries.to_json, expires_in: STALE_CACHE_TTL, raw: true)
          return Result.new(universities: entries, degraded: false)
        end

        fallback = read_cached_universities(STALE_CACHE_KEY) || []
        Rails.cache.write(
          CACHE_KEY,
          { 'universities' => fallback, 'degraded' => true }.to_json,
          expires_in: FAILURE_BACKOFF_TTL,
          raw: true
        )
        Result.new(universities: fallback, degraded: true)
      ensure
        Rails.cache.delete(LOCK_KEY)
      end
    end

    def self.normalize_entry(entry)
      return nil unless entry.is_a?(Hash)

      host = entry['host'].to_s.strip.downcase
      return nil if host.blank?

      {
        'host' => host,
        'instance_name' => entry['instance_name'].to_s.strip,
        'instance_type' => entry['instance_type'].to_s.strip,
        'features' => entry['features'].is_a?(Hash) ? entry['features'] : {},
        'university_name' => entry['university_name'].to_s.strip,
        'university_short_name' => entry['university_short_name'].to_s.strip,
        'instance_logo_url' => entry['instance_logo_url'].to_s.strip,
        'university_logo_url' => entry['university_logo_url'].to_s.strip,
      }
    end
    private_class_method :normalize_entry

    def self.read_cached_result
      raw = Rails.cache.read(CACHE_KEY, raw: true)
      return nil if raw.blank?

      parsed = JSON.parse(raw)
      return nil unless parsed.is_a?(Hash) && parsed['universities'].is_a?(Array)

      Result.new(universities: parsed['universities'], degraded: parsed['degraded'] == true)
    rescue JSON::ParserError
      nil
    end
    private_class_method :read_cached_result

    def self.read_cached_universities(key)
      raw = Rails.cache.read(key, raw: true)
      return nil if raw.blank?

      parsed = JSON.parse(raw)
      parsed.is_a?(Array) ? parsed : nil
    rescue JSON::ParserError
      nil
    end
    private_class_method :read_cached_universities
  end
end
