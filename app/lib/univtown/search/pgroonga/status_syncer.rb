# frozen_string_literal: true

module Univtown
  module Search
    module Pgroonga
      class StatusSyncer < BaseSyncer
        INDEX_NAME = 'statuses'
        TABLE_NAME = 'statuses'
        PRIMARY_KEY = 'status_id'
        CONFLICT_COLUMN = 'status_id'
        INTEGER_PRIMARY_KEY = true
        MAX_TAG_BYTESIZE = 2048

        COLUMNS = %w(
          status_id
          account_id
          is_public
          searchable_by
          language
          properties
          tags
          text_raw
          text_normalized
          created_at
        ).freeze

        PRELOAD_ASSOCIATIONS = [
          :account,
          :media_attachments,
          :local_mentioned,
          :local_favorited,
          :local_reblogged,
          :local_bookmarked,
          :tags,
          :quote,
          { preview_cards_status: :preview_card },
          { preloadable_poll: :local_voters },
        ].freeze

        def import_scope
          Status.unscoped.kept.without_reblogs.includes(*PRELOAD_ASSOCIATIONS)
        end

        def build_document(status)
          is_public = status.public_visibility? &&
            status.account&.indexable? == true &&
            !status.reblog? &&
            status.deleted_at.nil?
          searchable_by = Array(status.searchable_by).uniq

          return nil if !is_public && searchable_by.empty?

          text_raw = status.searchable_text.to_s

          {
            status_id: status.id,
            account_id: status.account_id,
            is_public: is_public,
            searchable_by: searchable_by,
            language: status.language,
            properties: status.searchable_properties,
            tags: indexable_tags(status),
            text_raw: text_raw,
            text_normalized: ChineseNormalizer.to_simplified(text_raw).to_s,
            created_at: status.created_at,
          }
        end

        def sync_ids(ids)
          requested_ids = normalize_ids(ids)
          return { indexed: 0, removed: 0 } if requested_ids.empty?

          requested_statuses = Status.unscoped.where(id: requested_ids).pluck(:id, :reblog_of_id)
          reblog_ids = requested_statuses.filter_map { |id, reblog_of_id| id if reblog_of_id }
          proper_ids = requested_statuses.filter_map(&:last)
          all_ids = (requested_ids + proper_ids).uniq

          records = Status.unscoped.where(id: all_ids).includes(*PRELOAD_ASSOCIATIONS).to_a.index_by(&:id)
          documents = {}
          delete_ids = []

          all_ids.each do |id|
            status = records[id]

            if status.nil? || status.reblog? || !status.kept?
              delete_ids << id
              next
            end

            document = build_document(status)
            if document.nil?
              delete_ids << id
            else
              documents[id] = document
            end
          end

          reblog_ids.each { |id| delete_ids << id unless documents.key?(id) }
          delete_ids = (delete_ids + (requested_ids - documents.keys)).uniq - documents.keys

          indexed = documents.empty? ? 0 : upsert_documents(documents.values)
          removed = delete_ids.empty? ? 0 : delete_rows(delete_ids)
          { indexed: indexed, removed: removed }
        end

        def stale_ids(ids)
          requested_ids = normalize_ids(ids)
          return [] if requested_ids.empty?

          base_scope = Status.unscoped.kept.without_reblogs.where(id: requested_ids)
          valid_ids = base_scope.pluck(:id)
          return requested_ids if valid_ids.empty?

          indexable_ids = base_scope.public_visibility.joins(:account).where(account: { indexable: true }).pluck(:id)
          remaining_ids = valid_ids - indexable_ids
          return requested_ids - valid_ids if remaining_ids.empty?

          local_ids = Status.unscoped.kept.without_reblogs.local.where(id: remaining_ids).pluck(:id)
          eligible_ids = indexable_ids + local_ids
          remaining_ids -= local_ids

          unless remaining_ids.empty?
            eligible_ids.concat(
              Mention.active
                .joins(:account)
                .where(status_id: remaining_ids, accounts: { domain: nil })
                .distinct
                .pluck(:status_id)
            )
            eligible_ids.concat(
              Favourite
                .joins(:account)
                .where(status_id: remaining_ids, accounts: { domain: nil })
                .distinct
                .pluck(:status_id)
            )
            eligible_ids.concat(
              Bookmark
                .joins(:account)
                .where(status_id: remaining_ids, accounts: { domain: nil })
                .distinct
                .pluck(:status_id)
            )
            eligible_ids.concat(
              Status.unscoped
                .kept
                .joins(:account)
                .where(reblog_of_id: remaining_ids, accounts: { domain: nil })
                .distinct
                .pluck(:reblog_of_id)
            )
            eligible_ids.concat(
              PollVote
                .joins(:poll, :account)
                .where(polls: { status_id: remaining_ids }, accounts: { domain: nil })
                .distinct
                .pluck('polls.status_id')
            )
          end

          requested_ids - eligible_ids
        end

        private

        def indexable_tags(status)
          status.tags.each_with_object([]) do |tag, result|
            next unless indexable_tag?(tag)

            normalized = ChineseNormalizer.normalize_tag(tag.display_name)
            next if normalized.empty? || normalized.bytesize > MAX_TAG_BYTESIZE

            result << normalized
          end.uniq
        end

        def indexable_tag?(tag)
          if tag.respond_to?(:name)
            return false if tag.name.nil?

            tag.name.to_s.length <= Tag::HASHTAG_LENGTH_LIMIT
          else
            tag.display_name.to_s.length <= Tag::HASHTAG_LENGTH_LIMIT
          end
        end
      end
    end
  end
end
