# frozen_string_literal: true

require 'date'
require 'time'

module Univtown
  module Search
    module Pgroonga
      module SqlHelper
        module_function

        def quote(value, connection: nil)
          case value
          when nil
            'NULL'
          when true
            'TRUE'
          when false
            'FALSE'
          when Integer, Float
            value.to_s
          when String
            quote_string(value, connection: connection)
          when Array
            quote_array(value, connection: connection)
          when Time, DateTime
            quote_timestamp(value, connection: connection)
          else
            if value.respond_to?(:utc) && value.respond_to?(:iso8601)
              quote_timestamp(value, connection: connection)
            else
              raise ArgumentError, "Unsupported SQL value: #{value.class}"
            end
          end
        end

        def quote_array(values, cast: nil, connection: nil)
          values = Array(values)
          sql = if values.empty?
                  "'{}'"
                elsif connection.nil? && requires_connection?(values)
                  Connection.with_connection do |conn|
                    array_literal(values, connection: conn)
                  end
                else
                  array_literal(values, connection: connection)
                end

          cast ? "#{sql}::#{cast}[]" : sql
        end

        def array_literal(values, connection: nil)
          "ARRAY[#{values.map { |value| quote(value, connection: connection) }.join(', ')}]"
        end
        private_class_method :array_literal

        def quote_string(value, connection: nil)
          clean = value.to_s.delete("\u0000")
          if connection
            connection.quote(clean)
          else
            Connection.with_connection { |conn| conn.quote(clean) }
          end
        end
        private_class_method :quote_string

        def quote_timestamp(value, connection: nil)
          time = value.respond_to?(:utc) ? value.utc : value.to_time.utc
          "#{quote_string(time.iso8601(6), connection: connection)}::timestamptz"
        end
        private_class_method :quote_timestamp

        def requires_connection?(value)
          case value
          when String, Time, DateTime
            true
          when Array
            value.any? { |item| requires_connection?(item) }
          else
            value.respond_to?(:utc) && value.respond_to?(:iso8601)
          end
        end
        private_class_method :requires_connection?
      end
    end
  end
end
