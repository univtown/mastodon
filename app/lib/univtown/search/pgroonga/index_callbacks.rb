# frozen_string_literal: true

module Univtown
  module Search
    module Pgroonga
      module IndexCallbacks
        module_function

        def register(model_class, type_name, *args, **kwargs, &block)
          index_name = Buffer.normalize_index_name(type_name)
          return false if index_name.nil?

          options = args.last.is_a?(Hash) ? args.pop.dup : {}
          options.merge!(kwargs)
          method_name = args.first
          registration_key = [index_name, method_name&.to_s, block&.source_location, options]
          registered = model_class.instance_variable_get(:@univtown_pgroonga_callbacks) ||
            model_class.instance_variable_set(:@univtown_pgroonga_callbacks, {})
          return false if registered[registration_key]

          registered[registration_key] = true
          callback = build_callback(index_name, method_name, block)
          callback_options = options.slice(:if, :unless)

          if callback_options.empty?
            model_class.after_commit(&callback)
          else
            model_class.after_commit(**callback_options, &callback)
          end

          true
        end

        def build_callback(index_name, method_name, block)
          proc do |record = self|
            next unless Univtown::Search.pgroonga?

            ids = Univtown::Search::Pgroonga::IndexCallbacks.ids_for(record, method_name, block)
            next if ids.empty?

            Univtown::Search::Pgroonga::Buffer.enqueue(index_name, ids)
          end
        end

        def ids_for(record, method_name, block)
          case method_name&.to_s
          when 'status'
            if record.respond_to?(:status_id)
              [record.status_id].compact
            else
              target_ids(resolve_target(record, method_name, block))
            end
          when 'account'
            if record.respond_to?(:account_id)
              [record.account_id].compact
            else
              target_ids(resolve_target(record, method_name, block))
            end
          when 'proper'
            if record.respond_to?(:reblog_of_id)
              [record.reblog_of_id || record.id].compact
            else
              target_ids(resolve_target(record, method_name, block))
            end
          else
            target_ids(resolve_target(record, method_name, block))
          end
        end

        def target_ids(target)
          targets = target.respond_to?(:to_ary) ? target.to_ary : target
          Array(targets).flatten.compact.filter_map { |object| object.respond_to?(:id) ? object.id : object }
        end

        def resolve_target(record, method_name, block)
          if method_name.nil?
            block ? record.instance_exec(&block) : record
          elsif method_name.to_s == 'self'
            record
          else
            record.public_send(method_name)
          end
        rescue ActiveRecord::RecordNotFound, ActiveRecord::AssociationTypeMismatch
          nil
        end
      end
    end
  end
end
