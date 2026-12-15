# frozen_string_literal: true

require 'rails_helper'

RSpec.describe AccountSuggestions::SimilarProfilesSource do
  describe AccountSuggestions::SimilarProfilesSource::QueryBuilder do
    subject(:more_like_this) { described_class.new([1, 2], account).send(:must_clauses).first[:more_like_this] }

    let(:account) { Fabricate(:account) }

    before do
      allow(AccountsIndex).to receive(:prefix).and_return('univtown')
    end

    it 'uses the prefixed accounts index name' do
      expect(more_like_this[:like]).to eq([
                                            { _index: 'univtown_accounts', _id: 1 },
                                            { _index: 'univtown_accounts', _id: 2 },
                                          ])
    end

    it 'includes the Chinese text field' do
      expect(more_like_this[:fields]).to eq(%w(text text.stemmed text.chinese))
    end
  end

  describe '#get' do
    subject(:source) { described_class.new }

    let(:account) { Fabricate(:account) }
    let!(:followed_account) { Fabricate(:account) }

    before do
      account.follow!(followed_account)
      allow(Chewy).to receive(:enabled?).and_return(true)
    end

    [
      Faraday::ConnectionFailed,
      Elastic::Transport::Transport::Error,
      Errno::ENETUNREACH,
      OpenSSL::SSL::SSLError,
    ].each do |error_class|
      it "returns no suggestions when Elasticsearch raises #{error_class}" do
        allow(AccountSuggestions::SimilarProfilesSource::QueryBuilder).to receive(:new).and_raise(error_class)

        expect(source.get(account)).to eq []
      end
    end
  end
end
