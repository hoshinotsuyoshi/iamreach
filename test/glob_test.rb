# frozen_string_literal: true

require_relative "test_helper"

class GlobTest < Minitest::Test
  G = Iamreach::Glob

  def test_match
    assert G.match?("s3:get*", "s3:getobject")
    assert G.match?("*", "")
    assert G.match?("arn:aws:iam::*:role/app-*", "arn:aws:iam::111122223333:role/app-prod-task")
    assert G.match?("a?c", "abc")
    refute G.match?("a?c", "abbc")
    refute G.match?("lambda:get*", "lambda:updatefunctioncode")
    assert G.match?("a*b*c", "a-b-b-c")
  end

  def test_some_and_all_names_under_a_prefix
    assert G.some?("arn:fn:app-*", "arn:fn:")
    refute G.all?("arn:fn:app-*", "arn:fn:")
    assert G.all?("arn:fn:*", "arn:fn:")
    refute G.some?("arn:other:*", "arn:fn:")
  end
end
