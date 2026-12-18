# frozen_string_literal: true

module Iamreach
  # IAM wildcard match. Same automaton as `Iamreach.glob` in lean/Iamreach/Policy.lean,
  # so that the search here and the check in Lean agree.
  #
  # Strings are numbered once (id). The search asks by number (match_id? and so on), so that
  # its memo keys are Integers; match? / some? / all? take the strings.
  module Glob
    STAR = "*".ord
    ONE = "?".ord

    IDS = {} # String => id
    STRS = [] # id => String
    CODEPOINTS = [] # id => its codepoints, made when first matched
    # The answers depend on the two strings only, and the search asks the same ones many times.
    # Key: pattern id << 32 | string id.
    MEMO = { match: {}, some: {}, all: {} }.freeze

    module_function

    def id(str) = IDS[str] ||= (STRS << str.dup.freeze).size - 1
    def str(id) = STRS[id]
    def cps(id) = CODEPOINTS[id] ||= STRS[id].codepoints

    def closure(pat, i)
      return [i] if i == pat.size
      return [i] + closure(pat, i + 1) if pat[i] == STAR

      [i]
    end

    def step(pat, ch, i)
      return [] if i == pat.size
      return closure(pat, i) if pat[i] == STAR
      return closure(pat, i + 1) if pat[i] == ONE || pat[i] == ch

      []
    end

    def run(pat, str)
      states = closure(pat, 0)
      str.each do |ch|
        return [] if states.empty?

        states = states.flat_map { |i| step(pat, ch, i) }.uniq
      end
      states
    end

    # pattern matches all of str
    def match_id?(pat, str)
      memo = MEMO[:match]
      k = (pat << 32) | str
      v = memo[k]
      return v unless v.nil?

      p = cps(pat)
      memo[k] = run(p, cps(str)).include?(p.size)
    end

    # pattern matches pre + x for some x
    def some_id?(pat, pre)
      memo = MEMO[:some]
      k = (pat << 32) | pre
      v = memo[k]
      return v unless v.nil?

      memo[k] = !run(cps(pat), cps(pre)).empty?
    end

    # pattern matches pre + x for every x
    def all_id?(pat, pre)
      memo = MEMO[:all]
      k = (pat << 32) | pre
      v = memo[k]
      return v unless v.nil?

      p = cps(pat)
      memo[k] = run(p, cps(pre)).any? { |i| p[i..].all?(STAR) }
    end

    def match?(pat, str) = match_id?(id(pat), id(str))
    def some?(pat, pre) = some_id?(id(pat), id(pre))
    def all?(pat, pre) = all_id?(id(pat), id(pre))
  end
end
