# frozen_string_literal: true

require 'rails_helper'
require 'mastodon/cli/search'

RSpec.describe Mastodon::CLI::Search do
  subject(:cli) { described_class.new }

  before do
    allow(Univtown::Search).to receive(:pgroonga?).and_return(true)
  end

  describe '#deploy' do
    it 'delegates deployment to the PGroonga deployer' do
      result = Univtown::Search::Pgroonga::Deployer::Result.new(indexed: 2, removed: 1, dropped: false)
      deployer = instance_double(Univtown::Search::Pgroonga::Deployer, deploy!: result)
      allow(Univtown::Search::Pgroonga::Connection).to receive(:reset_pool!)

      allow(Univtown::Search::Pgroonga::Deployer).to receive(:new)
        .with(hash_including(only: nil, import: true, clean: true, reset: false, drop: false, concurrency: 5, batch_size: 100))
        .and_return(deployer)

      expect { cli.invoke(:deploy, [], {}) }.to output(/Indexed 2 records, de-indexed 1/).to_stdout
      expect(Univtown::Search::Pgroonga::Connection).to have_received(:reset_pool!).with(pool_size: 5)
      expect(Univtown::Search::Pgroonga::Deployer).to have_received(:new)
        .with(hash_including(only: nil, import: true, clean: true, reset: false, drop: false, concurrency: 5, batch_size: 100))
    end

    it 'passes --drop and --no-import options to the deployer' do
      result = Univtown::Search::Pgroonga::Deployer::Result.new(indexed: 0, removed: 0, dropped: true)
      deployer = instance_double(Univtown::Search::Pgroonga::Deployer, deploy!: result)

      allow(Univtown::Search::Pgroonga::Deployer).to receive(:new)
        .with(hash_including(drop: true, import: false, clean: false, reset: true))
        .and_return(deployer)

      expect { cli.invoke(:deploy, [], import: false, clean: false, drop: true, reset_schema: true) }
        .to output(/Dropped PGroonga search schema/).to_stdout
      expect(Univtown::Search::Pgroonga::Deployer).to have_received(:new)
        .with(hash_including(drop: true, import: false, clean: false, reset: true))
    end

    it 'treats --only-mapping as no import and no clean' do
      result = Univtown::Search::Pgroonga::Deployer::Result.new(indexed: 0, removed: 0, dropped: false)
      deployer = instance_double(Univtown::Search::Pgroonga::Deployer, deploy!: result)

      allow(Univtown::Search::Pgroonga::Deployer).to receive(:new)
        .with(hash_including(import: false, clean: false))
        .and_return(deployer)

      expect { cli.invoke(:deploy, [], only_mapping: true) }
        .to output(/Indexed 0 records, de-indexed 0/).to_stdout
      expect(Univtown::Search::Pgroonga::Deployer).to have_received(:new)
        .with(hash_including(import: false, clean: false))
    end

    it 'increments the progress bar from cumulative deploy counts' do
      result = Univtown::Search::Pgroonga::Deployer::Result.new(indexed: 5, removed: 1, dropped: false)
      deployer = instance_double(Univtown::Search::Pgroonga::Deployer, deploy!: result)
      progress_bar = Struct.new(:title, :total, :progress) do
        def finish; end
      end.new('', nil, 0)
      allow(ProgressBar).to receive(:create).and_return(progress_bar)
      captured_progress = nil

      allow(Univtown::Search::Pgroonga::Deployer).to receive(:new) do |*args, **kwargs|
        options = kwargs.empty? ? args.first : kwargs
        captured_progress = options[:progress]
        deployer
      end

      expect { cli.invoke(:deploy, [], {}) }.to output(/Indexed 5 records, de-indexed 1/).to_stdout
      raise 'progress callback was not captured' if captured_progress.nil?

      captured_progress.call(:import, 'statuses', 5)
      captured_progress.call(:import, 'statuses', 5)
      captured_progress.call(:clean, 'statuses', 3, 1)

      expect(progress_bar.progress).to eq(8)
    end

    it 'fails cleanly when the deployer raises a configuration error' do
      allow(Univtown::Search::Pgroonga::Deployer).to receive(:new)
        .and_raise(Univtown::Search::ConfigurationError, 'bad schema')

      expect { cli.invoke(:deploy, [], {}) }.to raise_error(Thor::Error, /bad schema/)
    end
  end

  describe '#vacuum' do
    it 'runs pgroonga_vacuum via the schema' do
      allow(Univtown::Search::Pgroonga::Schema).to receive(:vacuum!).and_return(true)

      expect { cli.invoke(:vacuum, [], {}) }.to output(/Vacuumed PGroonga search indexes/).to_stdout
      expect(Univtown::Search::Pgroonga::Schema).to have_received(:vacuum!)
    end

    it 'fails without reporting success when the extension is not installed' do
      allow(Univtown::Search::Pgroonga::Schema).to receive(:vacuum!).and_return(false)

      expect { cli.invoke(:vacuum, [], {}) }
        .to raise_error(Thor::Error, /extension is not installed/)
      expect(Univtown::Search::Pgroonga::Schema).to have_received(:vacuum!)
    end

    it 'fails when PGroonga is not enabled' do
      allow(Univtown::Search).to receive(:pgroonga?).and_return(false)

      expect { cli.invoke(:vacuum, [], {}) }.to raise_error(Thor::Error, /not enabled/)
    end
  end
end
