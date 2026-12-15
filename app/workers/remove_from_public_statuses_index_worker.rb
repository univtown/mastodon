# frozen_string_literal: true

class RemoveFromPublicStatusesIndexWorker
  include Sidekiq::Worker

  def perform(account_id)
    account = Account.find(account_id)

    return if account.indexable?

    if Univtown::Search.pgroonga?
      Univtown::Search::Pgroonga::Syncer.remove_account_public_statuses!(account_id)
    else
      account.remove_from_public_statuses_index!
    end
  rescue ActiveRecord::RecordNotFound
    true
  end
end
