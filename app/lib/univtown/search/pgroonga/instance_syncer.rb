# frozen_string_literal: true

module Univtown
  module Search
    module Pgroonga
      class InstanceSyncer < BaseSyncer
        INDEX_NAME = 'instances'
        TABLE_NAME = 'instances'
        PRIMARY_KEY = 'domain'
        CONFLICT_COLUMN = 'domain'
        INTEGER_PRIMARY_KEY = false

        COLUMNS = %w(
          domain
          accounts_count
        ).freeze

        def import_scope
          Instance.searchable
        end

        def build_document(instance)
          {
            domain: instance.domain,
            accounts_count: instance.accounts_count.to_i,
          }
        end

        def sync_ids(domains)
          requested_domains = Array(domains).flatten.compact.map(&:to_s).reject(&:empty?).uniq
          return { indexed: 0, removed: 0 } if requested_domains.empty?

          instances = Instance.searchable.where(domain: requested_domains).to_a
          documents = instances.map { |instance| build_document(instance) }
          document_domains = documents.pluck(:domain)
          delete_domains = requested_domains - document_domains

          indexed = documents.empty? ? 0 : upsert_documents(documents)
          removed = delete_domains.empty? ? 0 : delete_rows(delete_domains)
          { indexed: indexed, removed: removed }
        end

        def stale_ids(domains)
          requested_domains = Array(domains).flatten.compact.map(&:to_s).reject(&:empty?).uniq
          return [] if requested_domains.empty?

          eligible_domains = Instance.searchable.where(domain: requested_domains).pluck(:domain)
          requested_domains - eligible_domains
        end
      end
    end
  end
end
