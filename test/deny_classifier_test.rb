# frozen_string_literal: true

require_relative "test_helper"
require "stringio"

class DenyClassifierTest < Minitest::Test
  include FixtureHelper

  def classes(name)
    Iamreach::DenyClassifier.new(load_fixture(name)).run.to_h { [it.stmt.origin.to_s[/statement (\S+)/, 1], it.klass] }
  end

  def test_each_class_in_the_deny_fixture
    assert_equal({ "NoCodeChange" => :needed, "NoDbSecret" => :if_widened, "NoLambdaRead" => :if_widened,
                   "NoIam" => :if_broken, "NoAssume" => :if_broken, "NoAdminPolicy" => :in_move,
                   "NoDelete" => :outside }, classes("deny"))
  end

  # The classes as first written: every Deny left out in turn, every start searched again.
  def full_search_classes(model)
    dc = Iamreach::DenyClassifier.new(model)
    outcome = ->(**o) { dc.starts.flat_map { |st| Iamreach::Search.new(model, **o).run(st).violations.map { [st, it.item] } }.to_set }
    base = { plain: outcome.(), widen: outcome.(widen: true), weak: outcome.(weak: true) }
    plain = Iamreach::Search.new(model)
    dc.denies.map do |stmt, _|
      skip = Set[stmt].compare_by_identity
      if outcome.(skip:) != base[:plain] then :needed
      elsif outcome.(skip:, widen: true) != base[:widen] then :if_widened
      elsif outcome.(skip:, weak: true) != base[:weak] then :if_broken
      elsif plain.moves.any? { |m| plain.reqs(m).any? { Iamreach::Search.stmt_hits?(stmt, it.action, it.res, deny: true) } } then :in_move
      else :outside
      end
    end
  end

  def test_same_classes_as_searching_every_start_again
    %w[deny moves org reach safe managed].each do |name|
      next unless File.exist?(File.join(FIXTURES, name, "plan.json"))

      m = load_fixture(name)
      assert_equal full_search_classes(m), Iamreach::DenyClassifier.new(m).run.map(&:klass), name
    end
  end

  def test_scps_and_their_level
    entries = Iamreach::DenyClassifier.new(load_fixture("moves")).run
    assert_equal [[:needed, "SCP level 1"]], entries.map { [it.klass, it.owner.en] }
  end

  def test_report_in_both_languages
    out = StringIO.new
    Iamreach::CLI.run([File.join(FIXTURES, "deny", "plan.json"), "--config", File.join(FIXTURES, "deny", "iamreach.yml"),
                       "--no-lean", "--denies", "--lang", "ja"], out:)
    assert_includes out.string, "今の Allow のままで要る"
    assert_includes out.string, "どの move にも出ない (モデルの外):\n    - aws_iam_role_policy.readonly の文 NoDelete"
  end
end
