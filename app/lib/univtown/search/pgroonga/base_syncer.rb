# frozen_string_literal: true

require 'concurrent'
require_relative 'sql_helper'

module Univtown
  module Search
    module Pgroonga
      class BaseSyncer
        attr_reader :batch_size, :concurrency

        def initialize(batch_size: 1000, concurrency: 5)
          @batch_size = [Integer(batch_size), 1].max
          @concurrency = [Integer(concurrency), 1].max
        end

        def with_connection(&block)
          Connection.with_connection(&block)
        end

        def quote(value, connection: nil)
          self.class.quote(value, connection: connection)
        end

        def self.quote(value, connection: nil)
          SqlHelper.quote(value, connection: connection)
        end

        def upsert_documents(documents)
          return 0 if documents.empty?

          columns = self.class::COLUMNS
          conflict_column = self.class::CONFLICT_COLUMN
          table = qualified_table
          update_columns = columns - [conflict_column]
          update_clause = update_columns.map { |column| "#{column} = EXCLUDED.#{column}" }.join(', ')

          with_connection do |connection|
            documents.each_slice(500) do |slice|
              values_sql = slice.map do |document|
                "(#{columns.map { |column| quote(document.fetch(column.to_sym), connection: connection) }.join(', ')})"
              end.join(', ')

              sql = <<~SQL.squish
                INSERT INTO #{table} (#{columns.join(', ')})
                VALUES #{values_sql}
                ON CONFLICT (#{conflict_column}) DO UPDATE SET #{update_clause}
              SQL

              connection.execute(sql)
            end
          end

          documents.size
        end

        def delete_rows(ids)
          return 0 if ids.empty?

          table = qualified_table
          primary_key = self.class::PRIMARY_KEY

          with_connection do |connection|
            ids.each_slice(500) do |slice|
              sql = "DELETE FROM #{table} WHERE #{primary_key} IN (#{slice.map { |id| quote(id, connection: connection) }.join(', ')})"
              connection.execute(sql)
            end
          end

          ids.size
        end

        def import_scope
          raise NotImplementedError
        end

        def build_document(_record)
          raise NotImplementedError
        end

        def sync_ids(_ids)
          raise NotImplementedError
        end

        def stale_ids(_ids)
          raise NotImplementedError
        end

        def import_all!(batch_size: @batch_size, concurrency: @concurrency, &progress)
          batch_size = [Integer(batch_size), 1].max
          concurrency = [Integer(concurrency), 1].max
          counter = Concurrent::AtomicFixnum.new(0)
          mutex = Mutex.new

          process_batch = lambda do |records|
            documents = []
            delete_ids = []
            records.each do |record|
              document = build_document(record)
              if document
                documents << document
              elsif record.respond_to?(:id) && record.id
                delete_ids << record.id
              end
            end
            upsert_documents(documents) unless documents.empty?
            delete_rows(delete_ids) unless delete_ids.empty?
            value = counter.increment(documents.size)
            mutex.synchronize { progress&.call(value) }
          end

          if concurrency <= 1
            import_scope.reorder(nil).find_in_batches(batch_size: batch_size) do |records|
              process_batch.call(records)
            end
          else
            pool = Concurrent::FixedThreadPool.new(concurrency)
            futures = []

            begin
              import_scope.reorder(nil).find_in_batches(batch_size: batch_size) do |records|
                futures << Concurrent::Future.execute(executor: pool) do
                  ActiveRecord::Base.connection_pool.with_connection do
                    process_batch.call(records)
                  end
                end
                futures.shift.value! while futures.size >= concurrency * 4
              end

              futures.each(&:value!)
            ensure
              pool.shutdown
              pool.wait_for_termination
            end
          end

          counter.value
        end

        def clean!(&progress)
          processed = 0
          removed = 0
          last_id = nil
          primary_key = self.class::PRIMARY_KEY
          table = qualified_table
          integer_key = self.class::INTEGER_PRIMARY_KEY

          loop do
            ids = with_connection do |connection|
              condition = last_id.nil? ? '' : "WHERE #{primary_key} > #{quote(last_id, connection: connection)}"
              connection.select_values(
                "SELECT #{primary_key} FROM #{table} #{condition} ORDER BY #{primary_key} ASC LIMIT #{batch_size}"
              )
            end
            break if ids.empty?

            ids = ids.map(&:to_i) if integer_key
            stale = stale_ids(ids)
            removed += delete_rows(stale) unless stale.empty?
            processed += ids.size
            last_id = ids.last
            progress&.call(processed, removed)
          end

          [processed, removed]
        end

        protected

        def qualified_table
          "#{Schema.quoted_schema}.#{self.class::TABLE_NAME}"
        end

        def normalize_ids(ids)
          Array(ids).flatten.compact.filter_map do |value|
            candidate = value.respond_to?(:id) ? value.id : value
            Integer(candidate, exception: false)
          end.uniq
        end
      end
    end
  end
end
