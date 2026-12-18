# frozen_string_literal: true

require "json"

module Iamreach
  # AWS managed policies that the user fetched (`iamreach fetch-managed`), one JSON file
  # per policy in a directory outside the repository. Nothing is bundled.
  class ManagedPolicies
    def self.default_dir
      ENV["IAMREACH_MANAGED_DIR"] ||
        File.join(ENV["XDG_CACHE_HOME"] || File.expand_path("~/.cache"), "iamreach", "managed-policies")
    end

    def self.empty = new(nil)

    attr_reader :dir

    def initialize(dir = self.class.default_dir)
      @dir = dir
    end

    def all
      @all ||= if dir && File.directory?(dir)
                 Dir[File.join(dir, "*.json")].sort.to_h do |f|
                   p = JSON.parse(File.read(f))
                   [p.fetch("arn"), p]
                 end
               else
                 {}
               end
    end

    def [](arn) = all[arn]
  end
end
