# frozen_string_literal: true

require_relative 'base'

module Mastodon::CLI
  class Search < Base
    # Indices are sorted by amount of data to be expected in each, so that
    # smaller indices can go online sooner
    INDICES = [
      InstancesIndex,
      AccountsIndex,
      TagsIndex,
      PublicStatusesIndex,
      StatusesIndex,
    ].freeze

    option :concurrency, type: :numeric, default: 5, aliases: [:c], desc: 'Workload will be split between this number of threads'
    option :batch_size, type: :numeric, default: 100, aliases: [:b], desc: 'Number of records in each batch'
    option :only, type: :array, enum: %w(instances accounts tags statuses public_statuses), desc: 'Only process these indices'
    option :import, type: :boolean, default: true, desc: 'Import data from the database to the index'
    option :clean, type: :boolean, default: true, desc: 'Remove outdated documents from the index'
    option :reset_chewy, type: :boolean, default: false, desc: "Reset Chewy's internal index"
    option :reset_schema, type: :boolean, default: false, desc: 'Reset the PGroonga search schema'
    option :drop, type: :boolean, default: false, desc: 'Drop the PGroonga search schema'
    option :only_mapping, type: :boolean, default: false, desc: 'Update the index specification without re-index'
    desc 'deploy', 'Create or upgrade Elasticsearch indices and populate them'
    long_desc <<~LONG_DESC
      If Elasticsearch is empty, this command will create the necessary indices
      and then import data from the database into those indices.

      This command will also upgrade indices if the underlying schema has been
      changed since the last run. Index upgrades erase index data.

      Even if creating or upgrading indices is not necessary, data from the
      database will be imported into the indices, unless overridden with --no-import.
    LONG_DESC
    def deploy
      return deploy_pgroonga if Univtown::Search.pgroonga?

      verify_deploy_options!

      indices = if options[:only]
                  options[:only].map { |str| "#{str.camelize}Index".constantize }
                else
                  INDICES
                end

      pool      = Concurrent::FixedThreadPool.new(options[:concurrency], max_queue: options[:concurrency] * 10)
      importers = indices.index_with { |index| "Importer::#{index.name}Importer".constantize.new(batch_size: options[:batch_size], executor: pool) }
      progress  = ProgressBar.create(
        {
          total: nil,
          format: '%t%c/%u |%b%i| %e (%r docs/s)',
          autofinish: false,
        }.merge(progress_output_options)
      )

      Chewy::Stash::Specification.reset! if options[:reset_chewy]

      if options[:only_mapping]
        indices.select { |index| index.specification.changed? }.each do |index|
          progress.title = "Updating mapping for #{index} "
          index.update_specification
          index.specification.lock!
        end

        progress.title = 'Done! '
        progress.finish

        say('Updated index mappings', :green, true)
        return
      end

      # First, ensure all indices are created and have the correct
      # structure, so that live data can already be written
      indices.select { |index| index.specification.changed? }.each do |index|
        progress.title = "Upgrading #{index} "
        index.purge
        index.specification.lock!
      end

      progress.title = 'Estimating workload '
      progress.total = indices.sum { |index| importers[index].estimate! }

      reset_connection_pools!

      added   = 0
      removed = 0

      indices.each do |index|
        importer = importers[index]
        importer.optimize_for_import!

        importer.on_progress do |(indexed, deleted)|
          progress.total = nil if progress.progress + indexed + deleted > progress.total
          progress.progress += indexed + deleted
          added   += indexed
          removed += deleted
        end

        importer.on_failure do |reason|
          progress.log(pastel.red("Error while importing #{index}: #{reason}"))
        end

        if options[:import]
          progress.title = "Importing #{index} "
          importer.import!
        end

        if options[:clean]
          progress.title = "Cleaning #{index} "
          importer.clean_up!
        end
      ensure
        importer.optimize_for_search!
      end

      progress.title = 'Done! '
      progress.finish

      say("Indexed #{added} records, de-indexed #{removed}", :green, true)
    rescue Elastic::Transport::Transport::ServerError => e
      fail_with_message <<~ERROR
        There was an issue connecting to the search server. Make sure the
        server is configured and running correctly, and that the environment
        variable settings match what the server is expecting.

        #{e.message}
      ERROR
    end

    desc 'vacuum', 'Optimize PGroonga search indexes'
    long_desc <<~LONG_DESC
      Runs PostgreSQL's pgroonga_vacuum() function to clean up unused
      internal Groonga objects for the PGroonga search schema.
    LONG_DESC
    def vacuum
      fail_with_message 'PGroonga is not enabled' unless Univtown::Search.pgroonga?

      fail_with_message 'PGroonga extension is not installed' unless Univtown::Search::Pgroonga::Schema.vacuum!
      say('Vacuumed PGroonga search indexes', :green, true)
    rescue ActiveRecord::StatementInvalid => e
      fail_with_message "PGroonga vacuum failed: #{e.message}"
    end

    private

    def deploy_pgroonga
      verify_deploy_options!
      reset_connection_pools!
      Univtown::Search::Pgroonga::Connection.reset_pool!(pool_size: options[:concurrency])

      progress = ProgressBar.create(
        {
          total: nil,
          format: '%t%c/%u |%b%i| %e (%r docs/s)',
          autofinish: false,
        }.merge(progress_output_options)
      )
      last_progress = Hash.new(0)

      deployer = Univtown::Search::Pgroonga::Deployer.new(
        only: options[:only],
        import: options[:import] && !options[:only_mapping],
        clean: options[:clean] && !options[:only_mapping],
        concurrency: options[:concurrency],
        batch_size: options[:batch_size],
        reset: options[:reset_chewy] || options[:reset_schema],
        drop: options[:drop],
        progress: lambda do |event, name, *counts|
          progress.title = event == :import ? "Importing #{name} " : "Cleaning #{name} "
          current = counts.first.to_i
          key = [event, name]
          delta = current - last_progress[key]
          next unless delta.positive?

          progress.total = nil if progress.total && progress.progress + delta > progress.total
          progress.progress += delta
          last_progress[key] = current
        end
      )

      result = deployer.deploy!
      progress.title = 'Done! '
      progress.finish
      if result.dropped
        say('Dropped PGroonga search schema', :green, true)
      else
        say("Indexed #{result.indexed} records, de-indexed #{result.removed}", :green, true)
      end
    rescue ArgumentError, Univtown::Search::ConfigurationError, ActiveRecord::StatementInvalid => e
      fail_with_message "PGroonga search deployment failed: #{e.message}"
    end

    def verify_deploy_options!
      verify_deploy_concurrency!
      verify_deploy_batch_size!
    end

    def verify_deploy_concurrency!
      fail_with_message 'Cannot run with this concurrency setting, must be at least 1' if options[:concurrency] < 1
    end

    def verify_deploy_batch_size!
      fail_with_message 'Cannot run with this batch_size setting, must be at least 1' if options[:batch_size] < 1
    end

    def progress_output_options
      Rails.env.test? ? { output: ProgressBar::Outputs::Null } : {}
    end
  end
end
