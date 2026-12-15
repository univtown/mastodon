# frozen_string_literal: true

require 'English'

module Univtown
  module Search
    module Pgroonga
      module Buffer
        THREAD_KEY = :univtown_search_pgroonga_buffer
        QUEUE_PREFIX = 'univtown:search:pgroonga:queue'

        INDEX_ALIASES = {
          'statuses' => 'statuses',
          'public_statuses' => 'statuses',
          'StatusesIndex' => 'statuses',
          'PublicStatusesIndex' => 'statuses',
          'accounts' => 'accounts',
          'AccountsIndex' => 'accounts',
          'tags' => 'tags',
          'TagsIndex' => 'tags',
          'instances' => 'instances',
          'InstancesIndex' => 'instances',
        }.freeze

        module_function

        def with_buffer
          return yield unless Univtown::Search.pgroonga?

          stack = (Thread.current[THREAD_KEY] ||= [])
          stash = Hash.new { |hash, key| hash[key] = [] }
          stack.push(stash)

          begin
            yield
          ensure
            stack.pop
            if stack.empty?
              Thread.current[THREAD_KEY] = nil
              pending_error = $ERROR_INFO
              begin
                flush_stash(stash)
              rescue => e
                raise unless pending_error

                Rails.logger.error("[Univtown::Search::Pgroonga] Failed to flush buffer: #{e.class}: #{e.message}") if defined?(Rails) && Rails.logger
              end
            else
              merge_stash(stack.last, stash)
            end
          end
        end

        def buffering?
          stack = Thread.current[THREAD_KEY]
          !stack.nil? && stack.any?
        end

        def enqueue(index_name, ids)
          normalized = normalize_index_name(index_name)
          return 0 if normalized.nil?

          normalized_ids = normalize_ids(normalized, ids)
          return 0 if normalized_ids.empty?

          if buffering?
            Thread.current[THREAD_KEY].last[normalized].concat(normalized_ids)
          else
            write_queue(normalized, normalized_ids)
          end

          normalized_ids.size
        end

        def normalize_index_name(index_name)
          return nil if index_name.nil?

          raw = index_name.to_s
          INDEX_ALIASES.fetch(raw) { INDEX_ALIASES[raw.split('::').last] }
        end

        def queue_key(index_name)
          "#{QUEUE_PREFIX}:#{normalize_index_name(index_name) || index_name}"
        end

        def normalize_ids(index_name, ids)
          if normalize_index_name(index_name) == 'instances'
            Array(ids).flatten.compact.filter_map do |value|
              candidate = value.respond_to?(:id) ? value.id : value
              domain = String(candidate).strip.downcase
              domain unless domain.empty?
            end.uniq
          else
            Array(ids).flatten.compact.filter_map do |value|
              candidate = value.respond_to?(:id) ? value.id : value
              integer = Integer(candidate, exception: false)
              integer if integer&.positive?
            end.uniq
          end
        end

        def flush_stash(stash)
          stash.each do |index_name, ids|
            normalized_ids = normalize_ids(index_name, ids)
            next if normalized_ids.empty?

            write_queue(index_name, normalized_ids)
          end
        end

        def merge_stash(parent, child)
          child.each { |index_name, ids| parent[index_name].concat(ids) }
        end

        def write_queue(index_name, ids)
          RedisConnection.with do |redis|
            ids.each_slice(500) do |slice|
              redis.sadd(queue_key(index_name), slice)
            end
          end
        end
      end
    end
  end
end
