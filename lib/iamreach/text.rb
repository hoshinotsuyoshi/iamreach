# frozen_string_literal: true

module Iamreach
  # A piece of report text in English and Japanese.
  L = Data.define(:en, :ja) do
    def [](lang) = lang == :ja ? ja : en
    def to_s = en
  end

  LANGS = %i[en ja].freeze

  def self.t(text, lang) = text.is_a?(L) ? text[lang] : text.to_s
end
