# frozen_string_literal: true

class Api::V1::Univtown::UniversitiesController < Api::BaseController
  vary_by '', unless: :disallow_unauthenticated_api_access?

  def index
    result = UnivtownApi::Directory.fetch
    cache_even_if_authenticated! unless result.degraded || disallow_unauthenticated_api_access?

    render json: { universities: result.universities }
  end

  private

  def functional_endpoint_in_limited_federation_mode?
    true
  end
end
