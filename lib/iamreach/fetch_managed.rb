# frozen_string_literal: true

require "cgi"
require "fileutils"
require "json"
require "net/http"
require "uri"

module Iamreach
  # Fetches AWS managed policies from the AWS Managed Policy Reference into the user's
  # cache (ManagedPolicies.default_dir), one request every 0.5 s. Each file keeps the
  # default version, the creation / edit times shown on the page, the day retrieved and
  # the URL. The content is AWS's; its use is subject to AWS's terms.
  class FetchManaged
    BASE = "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/"
    DEFAULT_NAMES = %w[
      AdministratorAccess PowerUserAccess ReadOnlyAccess ViewOnlyAccess SecurityAudit
      IAMFullAccess IAMReadOnlyAccess AWSLambda_FullAccess AWSLambda_ReadOnlyAccess
      AWSLambdaBasicExecutionRole AWSLambdaVPCAccessExecutionRole SecretsManagerReadWrite
      AmazonS3FullAccess AmazonS3ReadOnlyAccess AmazonEC2ReadOnlyAccess CloudWatchReadOnlyAccess
      CloudWatchLogsReadOnlyAccess AmazonSSMReadOnlyAccess AWSCloudFormationReadOnlyAccess
      AmazonDynamoDBReadOnlyAccess
    ].freeze
    INTERVAL = 0.5

    def self.text_lines(html) = CGI.unescapeHTML(html.gsub(/<[^>]+>/, "\n")).lines.map(&:strip).reject(&:empty?)

    def self.after(lines, label)
      i = lines.index { it.start_with?(label) } or raise "no #{label.inspect}"
      rest = lines[i].delete_prefix(label).delete_prefix(":").strip
      rest = lines[i + 1].delete_prefix(":").strip if rest.empty?
      rest = lines[i + 2].strip if rest.empty?
      rest
    end

    # One page of the reference => the stored entry (without "retrieved").
    def self.parse(name, html)
      lines = text_lines(html)
      pre = html[%r{<pre[^>]*>(.*?)</pre>}m, 1] or raise "#{name}: no policy document"
      {
        "name" => name,
        "arn" => lines.find { it.start_with?("arn:aws:iam::aws:policy/") } || raise("#{name}: no ARN"),
        "version" => after(lines, "Policy version:")[/\Av\d+/] || raise("#{name}: no version"),
        "created" => after(lines, "Creation time"),
        "edited" => after(lines, "Edited time"),
        "url" => "#{BASE}#{name}.html",
        "document" => JSON.parse(CGI.unescapeHTML(pre.gsub(/<[^>]+>/, "")))
      }
    end

    def initialize(dir: ManagedPolicies.default_dir, out: $stdout, getter: nil, interval: INTERVAL)
      @dir = dir
      @out = out
      @get = getter || method(:http_get)
      @interval = interval
    end

    def run(names)
      names = DEFAULT_NAMES if names.empty?
      FileUtils.mkdir_p(@dir)
      retrieved = Time.now.utc.strftime("%Y-%m-%d")
      names.each_with_index do |n, i|
        raise ArgumentError, "not a policy page name: #{n}" unless n.match?(/\A[A-Za-z0-9_+=,.@-]+\z/)

        sleep @interval if i.positive?
        entry = self.class.parse(n, @get.("#{BASE}#{n}.html")).merge("retrieved" => retrieved)
        File.write(File.join(@dir, "#{n}.json"), JSON.pretty_generate(entry) + "\n")
        @out.puts "#{entry['arn']} #{entry['version']} (retrieved #{retrieved})"
      end
      @out.puts "saved in #{@dir}"
    end

    private

    def http_get(url)
      uri = URI(url)
      Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 10, read_timeout: 30) do |http|
        res = http.get(uri.request_uri, "User-Agent" => "iamreach")
        raise "#{url}: HTTP #{res.code}" unless res.is_a?(Net::HTTPSuccess)

        res.body.force_encoding("UTF-8")
      end
    end
  end
end
