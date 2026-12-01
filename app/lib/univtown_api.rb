# frozen_string_literal: true

module UnivtownApi
  STOPLIGHT_COOL_OFF_TIME = 60
  STOPLIGHT_THRESHOLD = 5

  class Error < StandardError; end

  class UnexpectedResponseError < Error
    attr_reader :status

    def initialize(status, message = nil)
      @status = status
      super(message || "Unexpected HTTP status #{status} from UnivTown API")
    end
  end

  class ServerError < UnexpectedResponseError; end

  def self.base_url
    Rails.configuration.x.mastodon.univtown_api&.[](:base_url).to_s.strip.sub(%r{/+\z}, '').presence
  end

  def self.configured?
    base_url.present?
  end

  def self.normalize_path(path)
    path_str = path.to_s
    path_str.start_with?('/') ? path_str : "/#{path_str}"
  end

  def self.endpoint_url(path, params: nil)
    return nil unless configured?

    normalized_path = normalize_path(path)
    uri = Addressable::URI.parse("#{base_url}#{normalized_path}")

    if params.present?
      query = (uri.query_values || {}).merge(params.compact.transform_keys(&:to_s))
      uri.query_values = query if query.present?
    end

    uri.to_s
  end

  def self.get_json(path, params: nil, headers: {})
    normalized_path = normalize_path(path)
    url = endpoint_url(normalized_path, params: params)
    return nil if url.blank?

    Stoplight(
      "api:univtown:#{normalized_path}",
      cool_off_time: STOPLIGHT_COOL_OFF_TIME,
      threshold: STOPLIGHT_THRESHOLD,
      tracked_errors: [*Mastodon::HTTP_CONNECTION_ERRORS, ServerError]
    ).run do
      Request.new(:get, url).add_headers({ 'Accept' => 'application/json' }.merge(headers)).perform do |res|
        raise ServerError, res.code if res.code >= 500
        raise UnexpectedResponseError, res.code unless res.code == 200

        JSON.parse(res.body_with_limit)
      end
    end
  end

  def self.fetch_json(path, params: nil, headers: {})
    get_json(path, params: params, headers: headers)
  rescue UnivtownApi::Error, *Mastodon::HTTP_CONNECTION_ERRORS, Mastodon::LengthValidationError, Mastodon::HostValidationError, Addressable::URI::InvalidURIError, JSON::ParserError, Stoplight::Error::RedLight => e
    Rails.logger.warn("UnivtownApi request to #{path} failed: #{e.class}: #{e.message}")
    nil
  end
end
