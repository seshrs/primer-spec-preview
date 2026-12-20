# frozen_string_literal: true

require 'minitest/autorun'
require 'stringio'
require_relative '../lib/github_oauth'

class GitHubOAuthTest < Minitest::Test
  # Replaces the network layer with canned responses keyed by URL suffix.
  class Stubbed < GitHubOAuth
    def initialize(responses, **kwargs)
      super(client_id: 'id', client_secret: 'secret', **kwargs)
      @responses = responses
    end

    private

    def request(_method, url, _token, form: nil)
      _, response = @responses.find { |suffix, _| url.end_with?(suffix) }
      raise response if response.is_a?(Exception)

      response
    end
  end

  def http_error(status) = GitHubOAuth::HTTPError.new(status, "GitHub returned #{status}")

  def oauth(responses, log = StringIO.new)
    Stubbed.new({ 'access_token' => { 'access_token' => 't' }, '/user' => { 'login' => 'bob' } }.merge(responses),
                logger: Logger.new(log))
  end

  def test_403_org_is_skipped_with_a_warning_but_other_orgs_still_count
    log = StringIO.new
    client = oauth({ '/orgs/restricted' => http_error(403), '/orgs/open' => { 'state' => 'active' } }, log)
    login, orgs, restricted = client.identify('code', 'http://cb', %w[restricted open])
    assert_equal 'bob', login
    assert_equal %w[open], orgs
    assert_equal %w[restricted], restricted
    assert_includes log.string, 'restricted'
  end

  def test_404_means_not_a_member
    _, orgs, restricted = oauth({ '/orgs/open' => http_error(404) }).identify('c', 'u', %w[open])
    assert_empty orgs
    assert_empty restricted # a plain non-member isn't an app-access problem
  end

  def test_pending_membership_does_not_count
    _, orgs = oauth({ '/orgs/open' => { 'state' => 'pending' } }).identify('c', 'u', %w[open])
    assert_empty orgs
  end

  def test_server_errors_still_fail
    client = oauth({ '/orgs/open' => http_error(502) })
    assert_raises(GitHubOAuth::HTTPError) { client.identify('c', 'u', %w[open]) }
  end
end
