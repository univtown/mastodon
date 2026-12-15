# frozen_string_literal: true

require 'rails_helper'

RSpec.describe TagSearchService do
  describe '#call' do
    let!(:one) { Fabricate(:tag, name: 'one') }
    let(:results) { subject.call('#one', limit: 5) }

    before { Fabricate(:tag, name: 'two') }

    context 'with postgres search' do
      it 'runs a search for tags' do
        expect(results)
          .to have_attributes(
            size: 1,
            first: eq(one)
          )
      end
    end

    context 'when elasticsearch is enabled', :search do
      it 'runs a search for tags' do
        expect(results)
          .to have_attributes(
            size: 1,
            first: eq(one)
          )
      end
    end

    context 'with a full-width hashtag prefix' do
      it 'strips the prefix before querying the database' do
        allow(Chewy).to receive(:enabled?).and_return(false)
        allow(Tag).to receive(:search_for).and_call_original

        results = subject.call('＃one', limit: 5)

        expect(results)
          .to have_attributes(
            size: 1,
            first: eq(one)
          )
        expect(Tag).to have_received(:search_for).with('one', 5, 0, an_instance_of(Hash))
      end

      it 'strips the prefix before building Elasticsearch queries' do
        allow(Chewy).to receive(:enabled?).and_return(true)
        service = described_class.new
        definition = instance_double(Chewy::Search::Request)
        expected_filter = {
          bool: {
            should: [
              { term: { reviewed: { value: true } } },
              { match: { name: { query: '中文' } } },
              { match: { 'name.chinese' => { query: '中文', operator: 'and' } } },
            ],
          },
        }

        allow(service).to receive(:elastic_stoplight_wrapper).and_return(instance_double(Stoplight::Domain::Light, run: [one]))
        allow(definition).to receive(:filter).with(expected_filter).and_return(definition)
        allow(TagsIndex).to receive(:query).with(
          hash_including(
            function_score: hash_including(
              query: hash_including(
                multi_match: hash_including(query: '中文')
              )
            )
          )
        ).and_return(definition)

        expect(service.call('＃中文', limit: 5, exclude_unreviewed: true)).to eq [one]

        expect(TagsIndex).to have_received(:query)
        expect(definition).to have_received(:filter).with(expected_filter)
      end
    end
  end

  describe 'Elasticsearch query building' do
    subject(:service) { described_class.new }

    before do
      service.instance_variable_set(:@query, '中文')
    end

    it 'searches the Chinese tag fields' do
      fields = service.send(:elastic_search_query).dig(:function_score, :query, :multi_match, :fields)

      expect(fields).to eq(%w(name.edge_ngram name name.chinese_edge_ngram name.chinese name.chinese_words))
    end

    it 'includes the Chinese name field in the unreviewed filter' do
      should = service.send(:elastic_search_filter).dig(:bool, :should)

      expect(should).to include(
        match: { 'name.chinese' => { query: '中文', operator: 'and' } }
      )
    end
  end
end
