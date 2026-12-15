# frozen_string_literal: true

require 'rails_helper'

RSpec.describe Admin::ServerCheck::ElasticSearchRunner do
  subject(:runner) { described_class.new }

  let(:user) { Fabricate(:user) }

  it_behaves_like 'a check runner available to devops users'

  describe '#run' do
    subject(:result) { runner.run }

    it 'uses the active search backend guard' do
      allow(Univtown::Search).to receive(:elasticsearch_active?).and_return(false)
      allow(Chewy).to receive(:enabled?)

      expect(result).to be_ok
      expect(Chewy).to_not have_received(:enabled?)
    end

    context 'when chewy is not enabled' do
      before do
        allow(Chewy).to receive(:enabled?).and_return(false)
      end

      it { is_expected.to be_ok }
    end

    context 'when chewy is enabled' do
      before do
        allow(Chewy).to receive(:enabled?).and_return(true)
        allow(Chewy.client).to receive(:info)
          .and_return({ 'version' => { 'number' => '1.2.3', 'minimum_wire_compatibility_version' => '99.9' } })
        allow(Chewy.client.cluster).to receive(:health).and_return({ 'status' => 'green', 'number_of_nodes' => 1 })
        allow(Chewy.client.indices).to receive_messages(get_mapping: {
          AccountsIndex.index_name => AccountsIndex.mappings_hash.deep_stringify_keys,
          StatusesIndex.index_name => StatusesIndex.mappings_hash.deep_stringify_keys,
          PublicStatusesIndex.index_name => PublicStatusesIndex.mappings_hash.deep_stringify_keys,
          InstancesIndex.index_name => InstancesIndex.mappings_hash.deep_stringify_keys,
          TagsIndex.index_name => TagsIndex.mappings_hash.deep_stringify_keys,
        }, get_settings: {
          'chewy_specifications' => {
            'settings' => {
              'index' => {
                'number_of_replicas' => 0,
              },
            },
          },
        })
        [AccountsIndex, StatusesIndex, PublicStatusesIndex, InstancesIndex, TagsIndex].each do |index|
          allow(index).to receive(:specification).and_return(instance_double(Chewy::Index::Specification, changed?: false))
        end
        allow(Chewy.client.nodes).to receive(:info).and_return(
          'nodes' => {
            'node-1' => {
              'name' => 'node-1',
              'plugins' => [
                { 'name' => 'analysis-ik' },
                { 'name' => 'analysis-stconvert' },
              ],
            },
          }
        )
      end

      context 'when everything is setup properly' do
        it { is_expected.to be_ok }

        it 'queries node plugin metadata explicitly' do
          result

          expect(Chewy.client.nodes).to have_received(:info).with(metric: 'plugins')
        end
      end

      context 'when a multi-node cluster has all required plugins on every node' do
        around do |example|
          original = ENV.fetch('ES_PRESET', nil)
          ENV['ES_PRESET'] = 'multiple_node_cluster'
          example.run
        ensure
          ENV['ES_PRESET'] = original
        end

        before do
          allow(Chewy.client.cluster).to receive(:health).and_return({ 'status' => 'green', 'number_of_nodes' => 2 })
          allow(Chewy.client.nodes).to receive(:info).and_return(
            'nodes' => {
              'node-1' => {
                'plugins' => [
                  { 'name' => 'elasticsearch-analysis-ik' },
                  { 'name' => 'elasticsearch-analysis-stconvert' },
                ],
              },
              'node-2' => {
                'plugins' => [
                  { 'name' => 'elasticsearch-analysis-ik' },
                  { 'name' => 'elasticsearch-analysis-stconvert' },
                ],
              },
            }
          )
        end

        it { is_expected.to be_ok }
      end

      context 'when the cluster uses OpenSearch plugin names' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_return(
            'nodes' => {
              'node-1' => {
                'plugins' => [
                  { 'name' => 'opensearch-analysis-ik' },
                  { 'name' => 'opensearch-analysis-stconvert' },
                ],
              },
            }
          )
        end

        it { is_expected.to be_ok }
      end

      context 'when Chinese analyzer plugins are missing' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_return(
            'nodes' => {
              'node-1' => {
                'plugins' => [
                  { 'name' => 'analysis-ik' },
                ],
              },
            }
          )
        end

        it 'is pending and reports the missing plugins' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :analyzer_plugins_missing, missing_plugins_str: 'analysis-stconvert')
        end
      end

      context 'when a node in a multi-node cluster is missing a required plugin' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_return(
            'nodes' => {
              'node-1' => {
                'plugins' => [
                  { 'name' => 'analysis-ik' },
                  { 'name' => 'analysis-stconvert' },
                ],
              },
              'node-2' => {
                'plugins' => [
                  { 'name' => 'analysis-ik' },
                ],
              },
            }
          )
        end

        it 'is pending and reports the logical plugin missing from any node' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :analyzer_plugins_missing, missing_plugins_str: 'analysis-stconvert')
        end
      end

      context 'when both Chinese analyzer plugins are missing' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_return(
            'nodes' => {
              'node-1' => { 'plugins' => [] },
            }
          )
        end

        it 'is pending and reports both plugins comma-separated' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :analyzer_plugins_missing, missing_plugins_str: 'analysis-ik, analysis-stconvert')
        end
      end

      context 'when the nodes list is empty' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_return('nodes' => {})
        end

        it { is_expected.to be_ok }
      end

      context 'when the nodes value is nil' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_return('nodes' => nil)
        end

        it { is_expected.to be_ok }
      end

      context 'when the nodes info request fails with a connection error' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_raise(Faraday::ConnectionFailed.new('connection refused'))
        end

        it 'returns an error status instead of reporting missing plugins' do
          expect(result).to be_error
          expect(result.data).to eq(error: 'connection refused')
        end
      end

      context 'when the nodes info request fails with a non-authorization transport error' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_raise(Elastic::Transport::Transport::Error, 'transport failure')
        end

        it 'returns an error status' do
          expect(result).to be_error
          expect(result.data).to eq(error: 'transport failure')
        end
      end

      context 'when the nodes info request is forbidden and analyze succeeds' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_raise(Elastic::Transport::Transport::Errors::Forbidden, '[403] Forbidden')
          allow(Chewy.client.indices).to receive(:analyze).and_return({ 'tokens' => [] })
        end

        it { is_expected.to be_ok }

        it 'falls back to per-plugin analyze probes' do
          result

          expect(Chewy.client.indices).to have_received(:analyze).with(
            body: {
              tokenizer: 'ik_max_word',
              text: '测试',
            }
          )
          expect(Chewy.client.indices).to have_received(:analyze).with(
            body: {
              tokenizer: 'standard',
              char_filter: [{ type: 'stconvert', convert_type: 't2s' }],
              text: '繁體',
            }
          )
        end
      end

      context 'when the nodes info request is unauthorized and analyze succeeds' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_raise(Elastic::Transport::Transport::Errors::Unauthorized, '[401] Unauthorized')
          allow(Chewy.client.indices).to receive(:analyze).and_return({ 'tokens' => [] })
        end

        it { is_expected.to be_ok }
      end

      context 'when the nodes info request and the analyze probe are both unauthorized' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_raise(Elastic::Transport::Transport::Errors::Unauthorized, '[401] Unauthorized')
          allow(Chewy.client.indices).to receive(:analyze).and_raise(Elastic::Transport::Transport::Errors::Unauthorized, '[401] Unauthorized')
        end

        it 'skips the plugin check' do
          expect(result).to be_ok
        end
      end

      context 'when the nodes info request and the analyze probe are both forbidden' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_raise(Elastic::Transport::Transport::Errors::Forbidden, '[403] Forbidden')
          allow(Chewy.client.indices).to receive(:analyze).and_raise(Elastic::Transport::Transport::Errors::Forbidden, '[403] Forbidden')
        end

        it 'skips the plugin check' do
          expect(result).to be_ok
        end
      end

      context 'when the analyze probe reports a missing tokenizer' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_raise(Elastic::Transport::Transport::Errors::Forbidden, '[403] Forbidden')
          allow(Chewy.client.indices).to receive(:analyze) do |body:|
            raise Elastic::Transport::Transport::Errors::BadRequest, '[400] failed to find global tokenizer under [ik_max_word]' if body[:tokenizer] == 'ik_max_word'

            { 'tokens' => [] }
          end
        end

        it 'is pending and reports the missing IK plugin' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :analyzer_plugins_missing, missing_plugins_str: 'analysis-ik')
        end
      end

      context 'when the analyze probe reports a missing char filter' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_raise(Elastic::Transport::Transport::Errors::Forbidden, '[403] Forbidden')
          allow(Chewy.client.indices).to receive(:analyze) do |body:|
            raise Elastic::Transport::Transport::Errors::BadRequest, '[400] failed to find global char_filter under [stconvert]' if body[:char_filter].present?

            { 'tokens' => [] }
          end
        end

        it 'is pending and reports the missing stconvert plugin' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :analyzer_plugins_missing, missing_plugins_str: 'analysis-stconvert')
        end
      end

      context 'when the analyze probes report both plugins missing' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_raise(Elastic::Transport::Transport::Errors::Forbidden, '[403] Forbidden')
          allow(Chewy.client.indices).to receive(:analyze) do |body:|
            raise Elastic::Transport::Transport::Errors::BadRequest, '[400] failed to find global tokenizer under [ik_max_word]' if body[:tokenizer] == 'ik_max_word'

            raise Elastic::Transport::Transport::Errors::BadRequest, '[400] failed to find global char_filter under [stconvert]'
          end
        end

        it 'is pending and reports both missing plugins' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :analyzer_plugins_missing, missing_plugins_str: 'analysis-ik, analysis-stconvert')
        end
      end

      context 'when the analyze probe fails with an unrelated bad request error' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_raise(Elastic::Transport::Transport::Errors::Forbidden, '[403] Forbidden')
          allow(Chewy.client.indices).to receive(:analyze).and_raise(
            Elastic::Transport::Transport::Errors::BadRequest,
            '[400] x_content_parse_exception: unknown field [char_filter]'
          )
        end

        it 'returns an error status' do
          expect(result).to be_error
          expect(result.data).to eq(error: '[400] x_content_parse_exception: unknown field [char_filter]')
        end
      end

      context 'when the analyze probe fails with a server error' do
        before do
          allow(Chewy.client.nodes).to receive(:info).and_raise(Elastic::Transport::Transport::Errors::Forbidden, '[403] Forbidden')
          allow(Chewy.client.indices).to receive(:analyze).and_raise(
            Elastic::Transport::Transport::Errors::InternalServerError,
            '[500] internal server error'
          )
        end

        it 'returns an error status' do
          expect(result).to be_error
          expect(result.data).to eq(error: '[500] internal server error')
        end
      end

      context 'with running version' do
        context 'when is missing' do
          before do
            allow(Chewy.client).to receive(:info).and_return({})
          end

          it 'is pending and sets the reason to running_check' do
            expect(result).to be_pending

            expect(result.data).to include(reason: :running_check, running_version: :missing)
          end
        end

        context 'when it fails' do
          before do
            stub_elasticsearch_error
          end

          it 'is pending and sets the reason to running_check' do
            expect(result).to be_pending

            expect(result.data).to include(reason: :running_check, running_version: :missing)
          end
        end
      end

      context 'when versions are not compatible' do
        before do
          allow(Chewy.client).to receive(:info)
            .and_return({ 'version' => { 'number' => '1.2.3', 'minimum_wire_compatibility_version' => '1.0' } })
        end

        it 'is pending and sets the reason to version_check' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :version_check, running_version: '1.2.3', required_version: '7.x')
        end
      end

      context 'when the health of the cluster is red' do
        before do
          allow(Chewy.client.cluster).to receive(:health).and_return({ 'status' => 'red', 'number_of_nodes' => 1 })
        end

        it 'is pending and sets the reason to cluster_health_red' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :cluster_health_red)
        end
      end

      context 'when indexes mismatch' do
        before do
          allow(Chewy.client.indices).to receive_messages(get_mapping: {
            AccountsIndex.index_name => { wrong: :value },
            StatusesIndex.index_name => { wrong: :value },
            PublicStatusesIndex.index_name => PublicStatusesIndex.mappings_hash.deep_stringify_keys,
            InstancesIndex.index_name => InstancesIndex.mappings_hash.deep_stringify_keys,
            TagsIndex.index_name => TagsIndex.mappings_hash.deep_stringify_keys,
          })
        end

        it 'is pending and sets the reason to index_mismatch' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :index_mismatch, mismatched_indexes: %w(accounts statuses))
        end
      end

      context 'when specifications mismatch' do
        before do
          allow(AccountsIndex.specification).to receive(:changed?).and_return(true)
        end

        it 'is pending and sets the reason to analysis_index_mismatch' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :analysis_index_mismatch, mismatched_specifications_indexes: %w(accounts))
        end
      end

      context 'when there is a low number of nodes for non single node configurations' do
        around do |example|
          original = ENV.fetch('ES_PRESET', nil)
          ENV['ES_PRESET'] = 'multiple_node_cluster'
          example.run
        ensure
          ENV['ES_PRESET'] = original if original.present?
        end

        it 'is pending and sets the reason to preset_single_node' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :preset_single_node)
        end
      end

      context 'when Chewy needs to be reset' do
        before do
          allow(Chewy.client.indices).to receive_messages(get_settings: {
            'chewy_specifications' => {
              'settings' => {
                'index' => {
                  'number_of_replicas' => 1,
                },
              },
            },
          })
        end

        it 'is pending and sets the reason to reset_chewy' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :reset_chewy)
        end
      end

      context 'when the health of the cluster is yellow' do
        before do
          allow(Chewy.client.cluster).to receive(:health).and_return({ 'status' => 'yellow', 'number_of_nodes' => 1 })
        end

        it 'is pending and sets the reason to cluster_health_yellow' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :cluster_health_yellow)
        end
      end

      context 'when the number of nodes does not match the preset' do
        before do
          allow(Chewy.client.cluster).to receive(:health).and_return({ 'status' => 'green', 'number_of_nodes' => 2 })
        end

        it 'is pending and sets the reason to preset' do
          expect(result).to be_pending

          expect(result.data).to include(reason: :preset)
        end
      end
    end
  end

  def stub_elasticsearch_error
    client = instance_double(Elasticsearch::Client)
    allow(client).to receive(:info).and_raise(Elastic::Transport::Transport::Error)
    allow(Chewy).to receive(:client).and_return(client)
  end
end
