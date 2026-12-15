# frozen_string_literal: true

class Admin::ServerCheck::PgroongaRunner
  include Admin::ServerCheck::Runner

  def authorized?(user)
    user.can?(:view_devops)
  end

  def run
    return ok unless Univtown::Search.pgroonga?

    schema = Univtown::Search::Pgroonga::Schema

    return pending(data: { reason: :extension_missing }, severity: :warning) unless schema.extension_installed?

    return pending(data: { reason: :schema_missing }, severity: :warning) unless schema.schema_exists?

    unless schema.schema_up_to_date?
      return pending(
        data: {
          reason: :schema_outdated,
          running_version: schema.schema_version.to_s,
          required_version: Univtown::Search::Pgroonga::Schema::SCHEMA_VERSION.to_s,
        },
        severity: :warning
      )
    end

    missing = schema.missing_objects
    if missing.any?
      return pending(
        data: {
          reason: :objects_missing,
          missing_objects: missing,
          missing_objects_str: missing.join(' '),
        },
        severity: :warning
      )
    end

    if wal_resource_manager_warning?(schema)
      return pending(
        data: {
          reason: :wal_resource_manager_disabled,
          postgresql_version: schema.postgresql_version.to_s,
        },
        severity: :suggestion
      )
    end

    ok(
      data: {
        pgroonga_version: schema.pgroonga_version.to_s,
        wal_resource_manager_enabled: schema.wal_resource_manager_enabled?,
      }
    )
  rescue => e
    error(data: { error: e.message })
  end

  private

  def wal_resource_manager_warning?(schema)
    schema.postgresql_version >= 15 &&
      !schema.wal_resource_manager_enabled? &&
      schema.replication_detected?
  rescue
    false
  end
end
