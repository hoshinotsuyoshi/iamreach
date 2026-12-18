# frozen_string_literal: true

require_relative "test_helper"

# Runs Lean (slow: about a second per check).
class LeanTest < Minitest::Test
  include FixtureHelper

  def setup
    skip_without_lean
    Iamreach::LeanCheck.build!
    @dir = Dir.mktmpdir("iamreach-test")
  end

  def test_closed_sets_check
    %w[safe deny org moves oidc].each do |name|
      m = load_fixture(name)
      s = Iamreach::Search.new(m)
      results = m.targets.map { s.run(it) }
      outcomes, = Iamreach::LeanCheck.check_all(m, results, File.join(@dir, name))
      results.each do |r|
        o = outcomes.fetch(r.start)
        if r.reachable?
          refute o.ok, "#{name} #{m.principals[r.start].label} reaches something; its set must not check"
        else
          assert o.ok, "#{name} #{m.principals[r.start].label}:\n#{o.output}"
          assert_empty o.axioms - Iamreach::LeanCheck::ALLOWED_AXIOMS
        end
      end
    end
  end

  def test_a_set_that_is_not_closed_fails
    m = load_fixture("reach")
    r = Iamreach::Search.new(m).run(idx(m, "app-prod-admin"))
    bad = r.with(principals: r.principals - [idx(m, "app-prod-task")])
    refute Iamreach::LeanCheck.check(m, bad, @dir).ok
  end

  def test_one_bad_set_does_not_hide_the_others
    m = load_fixture("reach")
    s = Iamreach::Search.new(m)
    rs = [idx(m, "app-prod-admin"), idx(m, "app-prod-readonly"), idx(m, "app-prod-task")].map { s.run(it) }
    outcomes, = Iamreach::LeanCheck.check_all(m, rs, @dir)
    assert outcomes[idx(m, "app-prod-admin")].ok
    refute outcomes[idx(m, "app-prod-readonly")].ok, "readonly reaches the secret; its set must not check"
    assert outcomes[idx(m, "app-prod-task")].ok
    assert_includes outcomes[idx(m, "app-prod-readonly")].output, "decide"
  end

  def test_a_reachable_secret_cannot_be_proved_safe
    m = load_fixture("reach")
    r = Iamreach::Search.new(m).run(idx(m, "app-prod-readonly"))
    refute Iamreach::LeanCheck.check(m, r, @dir).ok
  end

  def test_api_without_source_does_not_type_check
    ok, _, out = Iamreach::LeanCheck.run_file(File.join(FIXTURES, "missing_source.lean"))
    refute ok
    assert_includes out, "src"
  end

  def test_catalog_matches_ruby
    out, st = Open3.capture2e(Iamreach::LeanCheck.lake, "env", "lean", "../scripts/catalog.lean", chdir: Iamreach::LeanCheck::LEAN_DIR)
    assert st.success?, out
    lean = out.lines.map { it.chomp.split("\t", -1) }
    ruby = Iamreach::Catalog::KINDS.values.flat_map do |k|
      k.apis.map { ["Iamreach.MoveKind.#{k.id}", it.action, it.action.downcase, it.src.kind.to_s, it.src.url.to_s] } +
        [["Iamreach.MoveKind.#{k.id}", "effect", "", k.effect.kind.to_s, k.effect.url.to_s]]
    end
    assert_equal ruby, lean
  end
end
