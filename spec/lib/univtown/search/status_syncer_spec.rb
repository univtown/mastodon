# frozen_string_literal: true

require 'rails_helper'

# rubocop:disable-next RSpec/SpecFilePathFormat
RSpec.describe Univtown::Search::Pgroonga::StatusSyncer do
  let(:syncer) { described_class.new }

  it 'preloads the quote association used by searchable properties' do
    expect(described_class::PRELOAD_ASSOCIATIONS).to include(:quote)
  end

  describe '#build_document' do
    let(:account) { double(indexable?: true) }
    let(:tag) { double(display_name: '測試') }
    let(:status) do
      double(
        id: 10,
        account_id: 20,
        public_visibility?: true,
        account: account,
        reblog?: false,
        deleted_at: nil,
        searchable_by: [30],
        language: 'zh',
        searchable_properties: ['poll'],
        tags: [tag],
        searchable_text: '繁體',
        created_at: Time.utc(2024, 1, 1)
      )
    end

    it 'builds a normalized public document' do
      document = syncer.build_document(status)

      expect(document).to include(
        status_id: 10,
        account_id: 20,
        is_public: true,
        searchable_by: [30],
        language: 'zh',
        properties: ['poll'],
        tags: ['测试'],
        text_raw: '繁體',
        text_normalized: '繁体'
      )
    end

    it 'keeps non-public statuses that are searchable by someone' do
      allow(status).to receive_messages(public_visibility?: false, searchable_by: [30])

      expect(syncer.build_document(status)).to include(is_public: false, searchable_by: [30])
    end

    it 'returns nil for statuses that are neither public nor searchable' do
      allow(status).to receive_messages(public_visibility?: false, searchable_by: [])

      expect(syncer.build_document(status)).to be_nil
    end

    it 'does not treat statuses from non-indexable accounts as public' do
      allow(account).to receive(:indexable?).and_return(false)

      expect(syncer.build_document(status)).to include(is_public: false)
    end

    it 'excludes tags whose names exceed the hashtag length limit' do
      overlong_ascii = double(
        name: 'a' * (Tag::HASHTAG_LENGTH_LIMIT + 1),
        display_name: 'a' * (Tag::HASHTAG_LENGTH_LIMIT + 1)
      )
      overlong_cjk = double(
        name: "#{'繁體' * (Tag::HASHTAG_LENGTH_LIMIT / 2)}繁",
        display_name: "#{'繁體' * (Tag::HASHTAG_LENGTH_LIMIT / 2)}繁"
      )
      divergent_name = double(
        name: 'a' * (Tag::HASHTAG_LENGTH_LIMIT + 1),
        display_name: '短標籤'
      )
      allow(status).to receive(:tags).and_return([tag, overlong_ascii, overlong_cjk, divergent_name])

      expect(syncer.build_document(status)).to include(tags: ['测试'])
    end

    it 'excludes tags whose normalized display names exceed the GIN byte limit' do
      oversized_display_name = double(
        name: 'uniq',
        display_name: "uniq#{'ﾞ' * 1000}"
      )
      allow(status).to receive(:tags).and_return([tag, oversized_display_name])

      expect(syncer.build_document(status)).to include(tags: ['测试'])
    end

    it 'includes and normalizes tags at the hashtag length limit' do
      ascii_boundary = double(
        name: 'a' * Tag::HASHTAG_LENGTH_LIMIT,
        display_name: 'a' * Tag::HASHTAG_LENGTH_LIMIT
      )
      cjk_boundary = double(
        name: '繁體' * (Tag::HASHTAG_LENGTH_LIMIT / 2),
        display_name: '繁體' * (Tag::HASHTAG_LENGTH_LIMIT / 2)
      )
      allow(status).to receive(:tags).and_return([tag, ascii_boundary, cjk_boundary])

      expected_tags = [
        '测试',
        'a' * Tag::HASHTAG_LENGTH_LIMIT,
        '繁体' * (Tag::HASHTAG_LENGTH_LIMIT / 2),
      ]

      expect(syncer.build_document(status)[:tags]).to eq(expected_tags)
    end

    it 'excludes tags with a nil name' do
      nil_name_tag = double(name: nil, display_name: '繁體')
      allow(status).to receive(:tags).and_return([tag, nil_name_tag])

      expect(syncer.build_document(status)).to include(tags: ['测试'])
    end

    it 'falls back to display_name when the tag does not respond to name' do
      short_tag = double(display_name: '繁體')
      overlong_tag = double(display_name: 'a' * (Tag::HASHTAG_LENGTH_LIMIT + 1))
      allow(status).to receive(:tags).and_return([short_tag, overlong_tag])

      expect(syncer.build_document(status)).to include(tags: ['繁体'])
    end
  end

  describe '#sync_ids' do
    let!(:account) { Fabricate(:account, indexable: true) }
    let!(:status) { Fabricate(:status, account: account, visibility: :public, text: 'hello') }

    before do
      allow(syncer).to receive_messages(upsert_documents: 0, delete_rows: 0)
    end

    it 'upserts qualifying statuses' do
      document_ids = []
      allow(syncer).to receive(:upsert_documents) do |documents|
        document_ids.concat(documents)
        0
      end

      syncer.sync_ids([status.id])

      expect(syncer).to have_received(:upsert_documents)
      expect(document_ids.pluck(:status_id)).to eq([status.id])
      expect(document_ids.first[:is_public]).to be(true)
    end

    it 'deletes statuses that no longer exist' do
      syncer.sync_ids([-1])

      expect(syncer).to have_received(:delete_rows).with([-1])
    end

    it 'deletes statuses that are neither public nor searchable' do
      remote_account = Fabricate(:account, domain: 'remote.example', indexable: false)
      private_status = Fabricate(:status, account: remote_account, visibility: :private, text: 'private')

      syncer.sync_ids([private_status.id])

      expect(syncer).to_not have_received(:upsert_documents)
      expect(syncer).to have_received(:delete_rows).with([private_status.id])
    end

    it 'maps reblogs to their proper status' do
      other_account = Fabricate(:account)
      reblog = Fabricate(:status, account: other_account, reblog: status, visibility: :public)

      document_ids = []
      allow(syncer).to receive(:upsert_documents) do |documents|
        document_ids.concat(documents)
        0
      end

      syncer.sync_ids([reblog.id])

      expect(syncer).to have_received(:upsert_documents)
      expect(document_ids.pluck(:status_id)).to eq([status.id])
      expect(syncer).to have_received(:delete_rows).with([reblog.id])
    end

    it 'returns indexed and removed counts' do
      expect(syncer.sync_ids([])).to eq(indexed: 0, removed: 0)
    end
  end

  describe '#stale_ids' do
    it 'keeps indexable public statuses and flags missing or ineligible ids' do
      account = Fabricate(:account, indexable: true)
      public_status = Fabricate(:status, account: account, visibility: :public, text: 'hello')
      remote_account = Fabricate(:account, domain: 'remote.example', indexable: false)
      private_status = Fabricate(:status, account: remote_account, visibility: :private, text: 'private')

      expect(syncer.stale_ids([public_status.id, private_status.id, -1]))
        .to contain_exactly(private_status.id, -1)
    end

    it 'keeps local statuses that are searchable by their author' do
      account = Fabricate(:account, indexable: false)
      status = Fabricate(:status, account: account, visibility: :private, text: 'local private')

      expect(syncer.stale_ids([status.id])).to eq([])
    end

    it 'bulk-checks every local interaction used by Status#searchable_by' do
      remote_author = Fabricate(:account, domain: 'remote.example', indexable: false)
      local_account = Fabricate(:account)

      mentioned_status = Fabricate(:status, account: remote_author, visibility: :private)
      Fabricate(:mention, account: local_account, status: mentioned_status)

      silent_mention_status = Fabricate(:status, account: remote_author, visibility: :private)
      Fabricate(:mention, account: local_account, status: silent_mention_status, silent: true)

      favourited_status = Fabricate(:status, account: remote_author, visibility: :private)
      Fabricate(:favourite, account: local_account, status: favourited_status)

      bookmarked_status = Fabricate(:status, account: remote_author, visibility: :private)
      Fabricate(:bookmark, account: local_account, status: bookmarked_status)

      reblogged_status = Fabricate(:status, account: remote_author, visibility: :private)
      Fabricate(:status, account: local_account, reblog: reblogged_status, visibility: :public)

      poll_status = Fabricate(:status, account: remote_author, visibility: :private)
      poll = Fabricate(:poll, account: remote_author, status: poll_status)
      Fabricate(:poll_vote, account: local_account, poll: poll)

      remote_only_status = Fabricate(:status, account: remote_author, visibility: :private)

      expect(
        syncer.stale_ids([
                           mentioned_status.id,
                           silent_mention_status.id,
                           favourited_status.id,
                           bookmarked_status.id,
                           reblogged_status.id,
                           poll_status.id,
                           remote_only_status.id,
                         ])
      ).to contain_exactly(silent_mention_status.id, remote_only_status.id)
    end

    it 'flags soft-deleted statuses even when they have local interactions' do
      remote_author = Fabricate(:account, domain: 'remote.example', indexable: false)
      local_account = Fabricate(:account)

      favourited = Fabricate(:status, account: remote_author, visibility: :private)
      Fabricate(:favourite, account: local_account, status: favourited)

      bookmarked = Fabricate(:status, account: remote_author, visibility: :private)
      Fabricate(:bookmark, account: local_account, status: bookmarked)

      mentioned = Fabricate(:status, account: remote_author, visibility: :private)
      Fabricate(:mention, account: local_account, status: mentioned)

      reblogged = Fabricate(:status, account: remote_author, visibility: :private)
      Fabricate(:status, account: local_account, reblog: reblogged, visibility: :public)

      voted = Fabricate(:status, account: remote_author, visibility: :private)
      poll = Fabricate(:poll, account: remote_author, status: voted)
      Fabricate(:poll_vote, account: local_account, poll: poll)

      statuses = [favourited, bookmarked, mentioned, reblogged, voted]
      statuses.each { |status| status.update_column(:deleted_at, Time.current) }

      expect(syncer.stale_ids(statuses.map(&:id))).to match_array(statuses.map(&:id))
    end

    it 'keeps targets eligible for local rebloggers based on account domain' do
      remote_author = Fabricate(:account, domain: 'remote.example', indexable: false)
      local_account = Fabricate(:account)
      status = Fabricate(:status, account: remote_author, visibility: :private)
      reblog = Fabricate(:status, account: local_account, reblog: status, visibility: :public)
      reblog.update_columns(local: false, uri: "https://legacy.example/statuses/#{reblog.id}")

      expect(syncer.stale_ids([status.id])).to eq([])
    end

    it 'uses a constant number of queries for a batch of candidates' do
      remote_author = Fabricate(:account, domain: 'remote.example', indexable: false)
      status_ids = Array.new(6) do
        Fabricate(:status, account: remote_author, visibility: :private).id
      end
      result = nil

      expect { result = syncer.stale_ids(status_ids) }.to execute_queries(8)
      expect(result).to match_array(status_ids)
    end
  end
end
