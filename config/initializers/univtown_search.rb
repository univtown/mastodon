# frozen_string_literal: true

Rails.application.config.to_prepare do
  Univtown::Search.validate_configuration!
end
