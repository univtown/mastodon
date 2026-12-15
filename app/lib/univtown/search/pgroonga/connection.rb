# frozen_string_literal: true

require 'English'

module Univtown
  module Search
    module Pgroonga
      module Connection
        module_function

        def with_connection(&block)
          connection_pool.with_connection(&block)
        end

        def connection_pool(pool_size: nil)
          if Univtown::Search.pgroonga_database_url
            if pool_size
              DedicatedRecord.establish_from_url!(pool_size: pool_size)
            else
              DedicatedRecord.establish_from_url!
            end
            DedicatedRecord.connection_pool
          else
            ActiveRecord::Base.connection_pool
          end
        end

        def with_query_timeout(timeout_ms = Univtown::Search.pgroonga_query_timeout_ms)
          timeout = Integer(timeout_ms)
          raise ArgumentError, 'timeout_ms must be positive' unless timeout.positive?

          with_connection do |connection|
            if connection.open_transactions.positive?
              previous_timeout = connection.select_value('SHOW statement_timeout')
              begin
                connection.transaction(requires_new: true) do
                  connection.execute("SET LOCAL statement_timeout = #{timeout}")
                  yield connection
                end
              ensure
                pending_error = $ERROR_INFO
                begin
                  connection.execute("SET LOCAL statement_timeout = #{connection.quote(previous_timeout.to_s)}")
                rescue ActiveRecord::StatementInvalid
                  raise unless pending_error
                end
              end
            else
              connection.transaction(requires_new: true) do
                connection.execute("SET LOCAL statement_timeout = #{timeout}")
                yield connection
              end
            end
          end
        end

        def reset_pool!(pool_size: nil)
          return unless Univtown::Search.pgroonga_database_url

          DedicatedRecord.establish_from_url!(pool_size: [pool_size, current_pool_size].compact.max)
        end

        def current_pool_size
          DedicatedRecord.connection_pool.size
        rescue ActiveRecord::ConnectionNotEstablished
          begin
            ActiveRecord::Base.connection_pool.size
          rescue ActiveRecord::ConnectionNotEstablished
            nil
          end
        end
      end
    end
  end
end
