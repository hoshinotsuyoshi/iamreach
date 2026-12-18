# frozen_string_literal: true

require_relative "test_helper"
require "stringio"

# No network: the page is a made-up one in the shape of the AWS Managed Policy Reference.
class FetchManagedTest < Minitest::Test
  include FixtureHelper

  PAGE = File.read(File.join(FixtureHelper::FIXTURES, "managed_page.html"))

  def test_parse
    e = Iamreach::FetchManaged.parse("ExampleReadOnly", PAGE)
    assert_equal "arn:aws:iam::aws:policy/ExampleReadOnly", e["arn"]
    assert_equal "v3", e["version"]
    assert_equal "January 01, 2020, 00:00 UTC", e["created"]
    assert_equal "January 01, 2026, 00:00 UTC", e["edited"]
    assert_equal ["s3:Get*"], e.dig("document", "Statement", 0, "Action")
  end

  def test_run_saves_into_the_directory_and_the_reader_uses_it
    Dir.mktmpdir do |dir|
      urls = []
      out = StringIO.new
      Iamreach::FetchManaged.new(dir:, out:, interval: 0, getter: ->(u) { urls << u; PAGE }).run(["ExampleReadOnly"])
      assert_equal ["https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ExampleReadOnly.html"], urls
      saved = JSON.parse(File.read(File.join(dir, "ExampleReadOnly.json")))
      assert_match(/\A\d{4}-\d\d-\d\d\z/, saved["retrieved"])
      assert Iamreach::ManagedPolicies.new(dir)["arn:aws:iam::aws:policy/ExampleReadOnly"]
    end
  end

  def test_rejects_names_that_are_not_page_names
    assert_raises(ArgumentError) do
      Iamreach::FetchManaged.new(dir: Dir.mktmpdir, out: StringIO.new, interval: 0, getter: ->(_) { PAGE }).run(["../x"])
    end
  end
end
