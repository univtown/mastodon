# frozen_string_literal: true

Chewy.strategy(:mastodon) do
  Univtown::Search::Pgroonga::Buffer.with_buffer do
    Rails.root.glob('db/seeds/*.rb').each do |seed|
      load seed
    end
  end
end
