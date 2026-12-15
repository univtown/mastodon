# frozen_string_literal: true

module Univtown
  module Search
    module Pgroonga
      class DedicatedRecord < ActiveRecord::Base # rubocop:disable Rails/ApplicationRecord
        self.abstract_class = true
        ESTABLISH_MUTEX = Mutex.new

        class << self
          def establish_from_url!(pool_size: nil)
            url = Univtown::Search.pgroonga_database_url
            return if url.to_s.empty?

            ESTABLISH_MUTEX.synchronize do
              if @established_url == url && @established_pool &&
                  (pool_size.nil? || pool_size.to_i <= @established_pool)
                return
              end

              desired_pool = pool_size || default_pool_size
              config = database_config_for(url, desired_pool)
              establish_connection(config)
              @established_url = url
              @established_pool = config[:max_connections]&.to_i || desired_pool.to_i
            end
          end

          def disconnect!
            ESTABLISH_MUTEX.synchronize do
              begin
                connection_pool.disconnect! if @established_url && connection_specification_name != ActiveRecord::Base.connection_specification_name
              rescue ActiveRecord::ConnectionNotEstablished
                nil
              ensure
                @established_url = nil
                @established_pool = nil
              end
            end
          end

          private

          def default_pool_size
            ActiveRecord::Base.connection_pool.size
          rescue ActiveRecord::ConnectionNotEstablished
            5
          end

          def database_config_for(url, pool_size)
            base = ActiveRecord::DatabaseConfigurations::UrlConfig.new(
              Rails.env.to_s,
              'pgroonga',
              url
            ).configuration_hash
            effective_pool = [
              base[:pool]&.to_i,
              base[:max_connections]&.to_i,
              pool_size&.to_i,
              1,
            ].compact.max

            base.except(:pool, :max_connections).merge(max_connections: effective_pool)
          end
        end
      end
    end
  end
end
