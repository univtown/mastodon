# frozen_string_literal: true

module Univtown
  module Search
    module Pgroonga
      class Deployer
        Result = Struct.new(:indexed, :removed, :dropped, keyword_init: true)

        def initialize(only: nil, import: true, clean: true, concurrency: 5, batch_size: 1000, reset: false, drop: false, progress: nil)
          @only = only
          @import = import
          @clean = clean
          @concurrency = concurrency
          @batch_size = batch_size
          @reset = reset
          @drop = drop
          @progress = progress
        end

        def deploy!
          if @drop
            Schema.drop!
            return Result.new(indexed: 0, removed: 0, dropped: true)
          end

          Schema.deploy!(only: @only, reset: @reset)
          syncer = Syncer.new(batch_size: @batch_size, concurrency: @concurrency)
          indexed = 0
          removed = 0

          if @import
            indexed = syncer.import_all!(only: @only) do |name, count|
              report(:import, name, count)
            end
          end

          if @clean
            _processed, removed = syncer.clean!(only: @only) do |name, processed, removed_count|
              report(:clean, name, processed, removed_count)
            end
          end

          Result.new(indexed: indexed, removed: removed, dropped: false)
        end

        def drop!
          Schema.drop!
          true
        end

        def vacuum!
          Schema.vacuum!
        end

        private

        def report(*)
          @progress&.call(*)
        end
      end
    end
  end
end
