# frozen_string_literal: true

require 'rails_helper'

# rubocop:disable-next RSpec/SpecFilePathFormat
RSpec.describe Univtown::Search::Pgroonga::IndexCallbacks do
  let(:model_class) do
    Class.new do
      class << self
        def callbacks
          @callbacks ||= []
        end

        def after_commit(**options, &block)
          callbacks << [options, block]
        end
      end
    end
  end

  before do
    allow(Univtown::Search).to receive(:pgroonga?).and_return(true)
  end

  it 'registers an after_commit callback' do
    expect(described_class.register(model_class, 'statuses', :self)).to be(true)
    expect(model_class.callbacks.size).to eq(1)
  end

  it 'resolves ids when executed via instance_exec like ActiveSupport::Callbacks' do
    described_class.register(model_class, 'accounts', :self)
    record_class = Struct.new(:id)
    record = record_class.new(99)

    allow(Univtown::Search::Pgroonga::Buffer).to receive(:enqueue)
    record.instance_exec(record, &model_class.callbacks.first.last)

    expect(Univtown::Search::Pgroonga::Buffer).to have_received(:enqueue).with('accounts', [99])
  end

  it 'maps public_statuses to the statuses queue' do
    described_class.register(model_class, 'public_statuses', :self)
    record = double(id: 7)

    allow(Univtown::Search::Pgroonga::Buffer).to receive(:enqueue)
    model_class.callbacks.first.last.call(record)

    expect(Univtown::Search::Pgroonga::Buffer).to have_received(:enqueue).with('statuses', [7])
  end

  it 'resolves association methods' do
    described_class.register(model_class, 'statuses', :proper)
    record = double(id: 1, reblog_of_id: 2)

    allow(Univtown::Search::Pgroonga::Buffer).to receive(:enqueue)
    model_class.callbacks.first.last.call(record)

    expect(Univtown::Search::Pgroonga::Buffer).to have_received(:enqueue).with('statuses', [2])
  end

  it 'resolves nil associations without enqueueing' do
    described_class.register(model_class, 'statuses', :status)
    record = double(id: 1, status_id: nil)

    allow(Univtown::Search::Pgroonga::Buffer).to receive(:enqueue)
    model_class.callbacks.first.last.call(record)

    expect(Univtown::Search::Pgroonga::Buffer).to_not have_received(:enqueue)
  end

  it 'short-circuits :status to status_id without loading the association' do
    described_class.register(model_class, 'statuses', :status)
    record = double(id: 1, status_id: 9)

    allow(Univtown::Search::Pgroonga::Buffer).to receive(:enqueue)
    model_class.callbacks.first.last.call(record)

    expect(Univtown::Search::Pgroonga::Buffer).to have_received(:enqueue).with('statuses', [9])
  end

  it 'short-circuits :account to account_id without loading the association' do
    described_class.register(model_class, 'accounts', :account)
    record = double(id: 1, account_id: 8)

    allow(Univtown::Search::Pgroonga::Buffer).to receive(:enqueue)
    model_class.callbacks.first.last.call(record)

    expect(Univtown::Search::Pgroonga::Buffer).to have_received(:enqueue).with('accounts', [8])
  end

  it 'resolves :status through the association when status_id is unavailable' do
    described_class.register(model_class, 'statuses', :status)
    record = double(status: double(id: 9))

    allow(Univtown::Search::Pgroonga::Buffer).to receive(:enqueue)
    model_class.callbacks.first.last.call(record)

    expect(Univtown::Search::Pgroonga::Buffer).to have_received(:enqueue).with('statuses', [9])
  end

  it 'resolves :account through the association when account_id is unavailable' do
    described_class.register(model_class, 'accounts', :account)
    record = double(account: double(id: 8))

    allow(Univtown::Search::Pgroonga::Buffer).to receive(:enqueue)
    model_class.callbacks.first.last.call(record)

    expect(Univtown::Search::Pgroonga::Buffer).to have_received(:enqueue).with('accounts', [8])
  end

  it 'resolves :proper through the association when reblog_of_id is unavailable' do
    described_class.register(model_class, 'statuses', :proper)
    record = double(proper: double(id: 12))

    allow(Univtown::Search::Pgroonga::Buffer).to receive(:enqueue)
    model_class.callbacks.first.last.call(record)

    expect(Univtown::Search::Pgroonga::Buffer).to have_received(:enqueue).with('statuses', [12])
  end

  it 'uses the record id for non-reblog proper targets' do
    described_class.register(model_class, 'statuses', :proper)
    record = double(id: 5, reblog_of_id: nil)

    allow(Univtown::Search::Pgroonga::Buffer).to receive(:enqueue)
    model_class.callbacks.first.last.call(record)

    expect(Univtown::Search::Pgroonga::Buffer).to have_received(:enqueue).with('statuses', [5])
  end

  it 'passes through callback conditions' do
    described_class.register(model_class, 'accounts', :self, if: :indexable?)

    expect(model_class.callbacks.first.first).to eq(if: :indexable?)
  end

  it 'does not register the same callback twice' do
    expect(described_class.register(model_class, 'accounts', :self)).to be(true)
    expect(described_class.register(model_class, 'accounts', :self)).to be(false)
    expect(model_class.callbacks.size).to eq(1)
  end

  it 'is inert when pgroonga is disabled at commit time' do
    allow(Univtown::Search).to receive(:pgroonga?).and_return(false)
    described_class.register(model_class, 'accounts', :self)

    allow(Univtown::Search::Pgroonga::Buffer).to receive(:enqueue)
    model_class.callbacks.first.last.call(double(id: 1))

    expect(Univtown::Search::Pgroonga::Buffer).to_not have_received(:enqueue)
  end
end
