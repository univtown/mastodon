# frozen_string_literal: true

require 'rails_helper'

RSpec.describe 'Univtown Universities' do
  include_context 'with API authentication'

  describe 'GET /api/v1/univtown/universities' do
    let(:universities) do
      [
        {
          'host' => 'uestc.social',
          'instance_name' => '成电河畔',
          'instance_type' => 'mastodon',
          'features' => {},
          'university_name' => '电子科技大学',
          'university_short_name' => '成电',
          'instance_logo_url' => '',
          'university_logo_url' => '',
        },
      ]
    end
    let(:degraded) { false }

    before do
      allow(UnivtownApi::Directory).to receive(:fetch).and_return(
        UnivtownApi::Directory::Result.new(universities: universities, degraded: degraded)
      )
    end

    context 'when logged out' do
      it 'returns http success, public caching, and universities json' do
        get api_v1_univtown_universities_path

        expect(response).to have_http_status(200)
        expect(response.content_type).to start_with('application/json')
        expect(response.headers['Cache-Control']).to include('public', 'max-age=300')
        expect(response.parsed_body).to eq({ 'universities' => universities })
      end

      context 'when upstream directory fetch is degraded' do
        let(:universities) { [] }
        let(:degraded) { true }

        it 'does not set public 5-minute caching' do
          get api_v1_univtown_universities_path

          expect(response).to have_http_status(200)
          expect(response.headers['Cache-Control'].to_s).to_not include('public')
          expect(response.headers['Cache-Control'].to_s).to_not include('max-age=300')
          expect(response.parsed_body).to eq({ 'universities' => [] })
        end
      end

      context 'when limited_federation_mode is enabled' do
        around do |example|
          original = Rails.configuration.x.mastodon.limited_federation_mode
          Rails.configuration.x.mastodon.limited_federation_mode = true
          example.run
        ensure
          Rails.configuration.x.mastodon.limited_federation_mode = original
        end

        it 'still allows unauthenticated access' do
          get api_v1_univtown_universities_path

          expect(response).to have_http_status(200)
          expect(response.parsed_body).to eq({ 'universities' => universities })
        end
      end
    end

    context 'when logged in' do
      it 'returns http success and universities json' do
        get api_v1_univtown_universities_path, headers: headers

        expect(response).to have_http_status(200)
        expect(response.content_type).to start_with('application/json')
        expect(response.parsed_body).to eq({ 'universities' => universities })
      end
    end
  end
end
