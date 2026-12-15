# frozen_string_literal: true

class AddToPublicStatusesIndexWorker
  include Sidekiq::Worker
  include DatabaseHelper

  sidekiq_options queue: 'pull'

  def perform(account_id)
    with_primary do
      @account = Account.find(account_id)
    end

    return unless @account.indexable?

    if Univtown::Search.pgroonga?
      Univtown::Search::Pgroonga::Syncer.sync_account_public_statuses!(account_id)
    else
      with_read_replica do
        @account.add_to_public_statuses_index!
      end
    end
  rescue ActiveRecord::RecordNotFound
    true
  end
end
