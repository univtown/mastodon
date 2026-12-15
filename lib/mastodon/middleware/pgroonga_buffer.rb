# frozen_string_literal: true

module Mastodon
  module Middleware
    class PgroongaBuffer
      def initialize(app)
        @app = app
      end

      def call(env)
        Univtown::Search::Pgroonga::Buffer.with_buffer { @app.call(env) }
      end
    end
  end
end
