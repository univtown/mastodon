# frozen_string_literal: true

module Univtown
  module Search
    module Pgroonga
      class TagSyncer < BaseSyncer
        INDEX_NAME = 'tags'
        TABLE_NAME = 'tags'
        PRIMARY_KEY = 'tag_id'
        CONFLICT_COLUMN = 'tag_id'
        INTEGER_PRIMARY_KEY = true
        MAX_DISPLAY_NAME_BYTESIZE = 2048

        COLUMNS = %w(
          tag_id
          name
          reviewed
          usage
          last_status_at
        ).freeze

        def import_scope
          eligible_scope
        end

        def build_document(tag)
          usage = tag.history.aggregate(7.days.ago.to_date..0.days.ago.to_date).accounts

          {
            tag_id: tag.id,
            name: ChineseNormalizer.to_simplified(tag.display_name.to_s).to_s,
            reviewed: tag.reviewed?,
            usage: usage.to_i,
            last_status_at: tag.last_status_at || tag.created_at,
          }
        rescue Redis::BaseError
          {
            tag_id: tag.id,
            name: ChineseNormalizer.to_simplified(tag.display_name.to_s).to_s,
            reviewed: tag.reviewed?,
            usage: 0,
            last_status_at: tag.last_status_at || tag.created_at,
          }
        end

        def sync_ids(ids)
          requested_ids = normalize_ids(ids)
          return { indexed: 0, removed: 0 } if requested_ids.empty?

          tags = eligible_scope.where(id: requested_ids).to_a
          documents = tags.map { |tag| build_document(tag) }
          document_ids = documents.pluck(:tag_id)
          delete_ids = requested_ids - document_ids

          indexed = documents.empty? ? 0 : upsert_documents(documents)
          removed = delete_ids.empty? ? 0 : delete_rows(delete_ids)
          { indexed: indexed, removed: removed }
        end

        def stale_ids(ids)
          requested_ids = normalize_ids(ids)
          return [] if requested_ids.empty?

          eligible_ids = eligible_scope.where(id: requested_ids).pluck(:id)
          requested_ids - eligible_ids
        end

        private

        def eligible_scope
          Tag.listable
            .indexable
            .where('OCTET_LENGTH(COALESCE(tags.display_name, tags.name)) <= ?', MAX_DISPLAY_NAME_BYTESIZE)
        end
      end
    end
  end
end
