# frozen_string_literal: true

module UnivtownSearchHelpers
  def with_univtown_env(values)
    original = values.keys.index_with { |key| ENV.fetch(key, nil) }
    values.each do |key, value|
      value.nil? ? ENV.delete(key) : ENV[key] = value.to_s
    end
    yield
  ensure
    original.each do |key, value|
      value.nil? ? ENV.delete(key) : ENV[key] = value
    end
  end
end

RSpec.configure do |config|
  config.include UnivtownSearchHelpers
end
