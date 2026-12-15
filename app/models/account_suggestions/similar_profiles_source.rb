# frozen_string_literal: true

class AccountSuggestions::SimilarProfilesSource < AccountSuggestions::Source
  class QueryBuilder < AccountSearchService::QueryBuilder
    def must_clauses
      [
        {
          more_like_this: {
            fields: %w(text text.stemmed text.chinese),
            like: @query.map { |id| { _index: AccountsIndex.index_name, _id: id } },
          },
        },

        {
          term: {
            properties: 'discoverable',
          },
        },
      ]
    end

    def must_not_clauses
      [
        {
          terms: {
            id: following_ids,
          },
        },

        {
          term: {
            properties: 'bot',
          },
        },
      ]
    end

    def should_clauses
      {
        term: {
          properties: {
            value: 'verified',
            boost: 2,
          },
        },
      }
    end
  end

  def get(account, limit: DEFAULT_LIMIT)
    recently_followed_account_ids = account.active_relationships.recent.limit(5).pluck(:target_account_id)
    return [] if recently_followed_account_ids.empty?

    ids = if Univtown::Search.pgroonga?
            Univtown::Search::Pgroonga::SimilarProfilesSearch.new(account, limit: limit).call(recently_followed_account_ids)
          elsif Univtown::Search.elasticsearch_active?
            QueryBuilder.new(recently_followed_account_ids, account).build.limit(limit).hits.pluck('_id').map(&:to_i)
          else
            return []
          end

    base_account_scope(account).where(id: ids).pluck(:id).zip([key].cycle)
  rescue Faraday::ConnectionFailed, Elastic::Transport::Transport::Error, Errno::ENETUNREACH, OpenSSL::SSL::SSLError
    []
  end

  private

  def key
    :similar_to_recently_followed
  end
end
