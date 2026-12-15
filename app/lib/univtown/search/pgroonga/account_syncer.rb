# frozen_string_literal: true

module Univtown
  module Search
    module Pgroonga
      class AccountSyncer < BaseSyncer
        INDEX_NAME = 'accounts'
        TABLE_NAME = 'accounts'
        PRIMARY_KEY = 'account_id'
        CONFLICT_COLUMN = 'account_id'
        INTEGER_PRIMARY_KEY = true

        COLUMNS = %w(
          account_id
          username
          display_name
          searchable_text
          properties
          followers_count
          following_count
          last_status_at
        ).freeze

        def import_scope
          Account.searchable.includes(:account_stat)
        end

        def build_document(account)
          stat = account.account_stat

          {
            account_id: account.id,
            username: [account.username, account.domain].compact.join('@'),
            display_name: ChineseNormalizer.to_simplified(account.display_name.to_s).to_s,
            searchable_text: ChineseNormalizer.to_simplified(account.searchable_text.to_s).to_s,
            properties: account.searchable_properties,
            followers_count: stat&.followers_count.to_i,
            following_count: stat&.following_count.to_i,
            last_status_at: stat&.last_status_at || account.created_at,
          }
        end

        def sync_ids(ids)
          requested_ids = normalize_ids(ids)
          return { indexed: 0, removed: 0 } if requested_ids.empty?

          accounts = Account.searchable.where(id: requested_ids).includes(:account_stat).to_a
          documents = accounts.map { |account| build_document(account) }
          document_ids = documents.pluck(:account_id)
          delete_ids = requested_ids - document_ids

          indexed = documents.empty? ? 0 : upsert_documents(documents)
          removed = delete_ids.empty? ? 0 : delete_rows(delete_ids)
          { indexed: indexed, removed: removed }
        end

        def stale_ids(ids)
          requested_ids = normalize_ids(ids)
          return [] if requested_ids.empty?

          eligible_ids = Account.searchable.where(id: requested_ids).pluck(:id)
          requested_ids - eligible_ids
        end
      end
    end
  end
end
