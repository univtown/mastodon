# frozen_string_literal: true

module Univtown
  module Search
    module Pgroonga
      class Syncer
        ENTITY_CLASSES = {
          'statuses' => 'StatusSyncer',
          'accounts' => 'AccountSyncer',
          'tags' => 'TagSyncer',
          'instances' => 'InstanceSyncer',
        }.freeze

        attr_reader :batch_size, :concurrency

        class << self
          def import_all!(batch_size: 1000, concurrency: 5, only: nil, &progress)
            new(batch_size: batch_size, concurrency: concurrency).import_all!(only: only, &progress)
          end

          def clean!(only: nil, batch_size: 1000, &progress)
            new(batch_size: batch_size).clean!(only: only, &progress)
          end

          def process_queue!(batch_size: 1000, max_per_run: 10_000)
            new(batch_size: batch_size).process_queue!(batch_size: batch_size, max_per_run: max_per_run)
          end

          def delete_by_account_id!(account_id)
            new.delete_by_account_id!(account_id)
          end

          def sync_account_public_statuses!(account_id, batch_size: 500)
            new(batch_size: batch_size).sync_account_public_statuses!(account_id, batch_size: batch_size)
          end

          def remove_account_public_statuses!(account_id)
            new.remove_account_public_statuses!(account_id)
          end

          def sync_instances!
            new.sync_instances!
          end
        end

        def initialize(batch_size: 1000, concurrency: 5)
          @batch_size = [Integer(batch_size), 1].max
          @concurrency = [Integer(concurrency), 1].max
        end

        def import_all!(batch_size: @batch_size, concurrency: @concurrency, only: nil, &progress)
          total = 0
          entities_for(only: only).each do |name|
            count = entity_syncer(name, batch_size: batch_size, concurrency: concurrency).import_all! do |indexed|
              progress&.call(name, indexed)
            end
            total += count
          end
          total
        end

        def clean!(only: nil, batch_size: @batch_size, &progress)
          processed_total = 0
          removed_total = 0

          entities_for(only: only).each do |name|
            processed, removed = entity_syncer(name, batch_size: batch_size).clean! do |processed_count, removed_count|
              progress&.call(name, processed_count, removed_count)
            end
            processed_total += processed
            removed_total += removed
          end

          [processed_total, removed_total]
        end

        def process_queue!(batch_size: @batch_size, max_per_run: 10_000)
          max_per_run = [Integer(max_per_run), 0].max
          return 0 if max_per_run.zero?

          syncers = ENTITY_CLASSES.each_key.map do |name|
            [name, entity_syncer(name, batch_size: batch_size, concurrency: 1)]
          end
          total = 0

          loop do
            progressed = false
            syncers.each do |name, syncer|
              break if total >= max_per_run

              limit = [batch_size, max_per_run - total].min
              count = process_entity_queue(name, syncer: syncer, batch_size: batch_size, limit: limit)
              next if count.zero?

              total += count
              progressed = true
            end
            break unless progressed
          end

          total
        end

        def delete_by_account_id!(account_id)
          id = Integer(account_id)
          return 0 unless Schema.schema_exists?

          schema = Schema.quoted_schema
          quoted_id = BaseSyncer.quote(id)

          Connection.with_connection do |connection|
            connection.execute("DELETE FROM #{schema}.statuses WHERE account_id = #{quoted_id}")
            connection.execute("DELETE FROM #{schema}.accounts WHERE account_id = #{quoted_id}")
          end

          true
        rescue ActiveRecord::StatementInvalid, ActiveRecord::ConnectionNotEstablished => e
          log_warning("Failed to delete account #{account_id} from search indexes: #{e.class}: #{e.message}")
          0
        end

        def sync_account_public_statuses!(account_id, batch_size: @batch_size)
          id = Integer(account_id)
          status_syncer = StatusSyncer.new(batch_size: batch_size)

          Status.unscoped.kept.without_reblogs.public_visibility.where(account_id: id).find_in_batches(batch_size: batch_size) do |statuses|
            status_syncer.sync_ids(statuses.map(&:id))
          end

          AccountSyncer.new(batch_size: batch_size).sync_ids([id])
          true
        end

        def remove_account_public_statuses!(account_id)
          id = Integer(account_id)
          return false unless Schema.schema_exists?

          schema = Schema.quoted_schema
          quoted_id = BaseSyncer.quote(id)

          Connection.with_connection do |connection|
            connection.execute("UPDATE #{schema}.statuses SET is_public = FALSE WHERE account_id = #{quoted_id} AND is_public = TRUE")
            connection.execute("DELETE FROM #{schema}.statuses WHERE account_id = #{quoted_id} AND is_public = FALSE AND searchable_by = '{}'")
          end

          true
        end

        def sync_instances!
          syncer = InstanceSyncer.new(batch_size: batch_size)
          indexed = syncer.import_all!(batch_size: batch_size, concurrency: 1)
          _processed, removed = syncer.clean! { |_p, _r| nil }
          { indexed: indexed, removed: removed }
        end

        private

        def entities_for(only: nil)
          Schema.normalize_only(only)
        end

        def entity_syncer(name, batch_size: @batch_size, concurrency: @concurrency)
          Univtown::Search::Pgroonga.const_get(ENTITY_CLASSES.fetch(name)).new(batch_size: batch_size, concurrency: concurrency)
        end

        def process_entity_queue(name, syncer:, batch_size:, limit:)
          key = Buffer.queue_key(name)
          processed = 0

          while processed < limit
            count = [batch_size, limit - processed].min
            ids = RedisConnection.with do |redis|
              result = redis.spop(key, count)
              result.is_a?(Array) ? result.compact : Array(result)
            end
            break if ids.empty?

            parsed_ids = name == 'instances' ? ids : ids.filter_map { |value| Integer(value, exception: false) }
            unless parsed_ids.empty?
              begin
                syncer.sync_ids(parsed_ids)
              rescue
                begin
                  RedisConnection.with { |redis| redis.sadd(key, ids) }
                rescue Redis::BaseError => e
                  Rails.logger.error("[Univtown::Search::Pgroonga] Failed to requeue #{name}: #{e.class}: #{e.message}") if defined?(Rails) && Rails.logger
                end
                raise
              end
            end
            processed += ids.size
            yield(name, processed) if block_given?
          end

          processed
        end

        def log_warning(message)
          return unless defined?(Rails) && Rails.logger

          Rails.logger.warn("[Univtown::Search::Pgroonga] #{message}")
        end
      end
    end
  end
end
