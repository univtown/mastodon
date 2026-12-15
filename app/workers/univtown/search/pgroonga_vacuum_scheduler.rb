# frozen_string_literal: true

module Univtown
  module Search
    class PgroongaVacuumScheduler
      include Sidekiq::Worker

      sidekiq_options retry: 0, lock: :until_executed, lock_ttl: 1.hour.to_i

      def perform
        return unless Univtown::Search.pgroonga? && Univtown::Search.pgroonga_vacuum_enabled?

        Univtown::Search::Pgroonga::Schema.vacuum!
      end
    end
  end
end
