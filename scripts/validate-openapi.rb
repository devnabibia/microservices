#!/usr/bin/env ruby
require "yaml"

spec_path = File.expand_path("../docs/openapi.yaml", __dir__)
document = YAML.safe_load_file(spec_path, aliases: false)

abort "OpenAPI version must be 3.1.0" unless document["openapi"] == "3.1.0"
abort "OpenAPI info.title is required" unless document.dig("info", "title").is_a?(String)
abort "OpenAPI servers must be declared" unless document["servers"].is_a?(Array) && !document["servers"].empty?

paths = document["paths"]
abort "OpenAPI paths must be a non-empty mapping" unless paths.is_a?(Hash) && !paths.empty?

required_paths = %w[
  /user/register
  /user/login
  /user/refresh
  /user/logout
  /user/password/change
  /user/sessions
  /user/sessions/{id}
  /user/sessions/revoke-all
  /admin/users
  /admin/audit-events
]
missing = required_paths.reject { |path| paths.key?(path) }
abort "OpenAPI paths missing: #{missing.join(', ')}" unless missing.empty?

valid_methods = %w[get post put patch delete options head]
paths.each do |path, path_item|
  abort "Invalid path key: #{path}" unless path.start_with?("/")
  abort "Path item must be a mapping: #{path}" unless path_item.is_a?(Hash)
  path_item.each do |method, operation|
    next unless valid_methods.include?(method)
    abort "Operation must be a mapping: #{method.upcase} #{path}" unless operation.is_a?(Hash)
    abort "Operation responses are required: #{method.upcase} #{path}" unless operation["responses"].is_a?(Hash) && !operation["responses"].empty?
  end
end

schemes = document.dig("components", "securitySchemes")
abort "Bearer authentication scheme is missing" unless schemes.is_a?(Hash) && schemes["bearerAuth"].is_a?(Hash)

puts "OpenAPI contract is valid YAML and contains #{paths.length} documented paths."
