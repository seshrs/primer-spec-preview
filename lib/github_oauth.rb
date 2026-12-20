# frozen_string_literal: true

require 'json'
require 'logger'
require 'net/http'
require 'uri'

# Minimal "Sign in with GitHub" (OAuth App) client, used only to identify a
# user and check which of the allowed orgs they belong to.
class GitHubOAuth
  class Error < StandardError; end

  # An unexpected HTTP status from GitHub.
  class HTTPError < Error
    attr_reader :status

    def initialize(status, message)
      super(message)
      @status = status
    end
  end

  def initialize(client_id:, client_secret:, logger: Logger.new($stderr))
    @client_id = client_id
    @client_secret = client_secret
    @logger = logger
  end

  attr_reader :client_id

  def configured?
    !@client_id.to_s.empty? && !@client_secret.to_s.empty?
  end

  def authorize_url(state, redirect_uri)
    query = URI.encode_www_form(
      client_id: @client_id, redirect_uri: redirect_uri, state: state, scope: 'read:org'
    )
    "https://github.com/login/oauth/authorize?#{query}"
  end

  # Returns the user's login, the subset of `orgs` they are active members of,
  # and the orgs whose membership couldn't be read because the org hasn't
  # approved this OAuth app for the user.
  def identify(code, redirect_uri, orgs)
    token = exchange_code(code, redirect_uri)
    login = request(:get, 'https://api.github.com/user', token).fetch('login')
    restricted = []
    member_of = orgs.select { |org| active_member?(token, org, restricted) }
    [login, member_of, restricted]
  end

  private

  # 404: not a member. 403: the org restricts third-party OAuth apps and has
  # not approved this one, so membership can't be read. Neither should block
  # sign-in (the user may still be allowed another way); anything else should.
  def active_member?(token, org, restricted)
    url = "https://api.github.com/user/memberships/orgs/#{URI.encode_www_form_component(org)}"
    request(:get, url, token)['state'] == 'active'
  rescue HTTPError => e
    raise unless [403, 404].include?(e.status)

    if e.status == 403
      restricted << org
      @logger.warn "Could not check membership of #{org} (403): the org may need to approve this OAuth app"
    end
    false
  end

  def exchange_code(code, redirect_uri)
    body = request(:post, 'https://github.com/login/oauth/access_token', nil,
                   form: { client_id: @client_id, client_secret: @client_secret,
                           code: code, redirect_uri: redirect_uri })
    body['access_token'] || raise(Error, "GitHub did not return a token: #{body['error']}")
  end

  def request(method, url, token, form: nil)
    uri = URI(url)
    req = method == :post ? Net::HTTP::Post.new(uri) : Net::HTTP::Get.new(uri)
    req['Accept'] = 'application/json'
    req['User-Agent'] = 'primer-spec-preview'
    req['Authorization'] = "Bearer #{token}" if token
    req.set_form_data(form) if form
    res = Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 5, read_timeout: 10) { |h| h.request(req) }
    unless res.is_a?(Net::HTTPSuccess)
      raise HTTPError.new(res.code.to_i, "GitHub returned #{res.code} for #{uri.host}#{uri.path}")
    end

    JSON.parse(res.body)
  end
end
