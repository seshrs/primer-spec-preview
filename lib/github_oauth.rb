# frozen_string_literal: true

require 'json'
require 'net/http'
require 'uri'

# Minimal "Sign in with GitHub" (OAuth App) client, used only to identify a
# user and check which of the allowed orgs they belong to.
class GitHubOAuth
  class Error < StandardError; end

  def initialize(client_id:, client_secret:)
    @client_id = client_id
    @client_secret = client_secret
  end

  def configured?
    !@client_id.to_s.empty? && !@client_secret.to_s.empty?
  end

  def authorize_url(state, redirect_uri)
    query = URI.encode_www_form(
      client_id: @client_id, redirect_uri: redirect_uri, state: state, scope: 'read:org'
    )
    "https://github.com/login/oauth/authorize?#{query}"
  end

  # Returns the user's login and the subset of `orgs` they are active members of.
  def identify(code, redirect_uri, orgs)
    token = exchange_code(code, redirect_uri)
    login = request(:get, 'https://api.github.com/user', token).fetch('login')
    member_of = orgs.select do |org|
      membership = request(:get, "https://api.github.com/user/memberships/orgs/#{URI.encode_www_form_component(org)}",
                           token, allow_404: true)
      membership && membership['state'] == 'active'
    end
    [login, member_of]
  end

  private

  def exchange_code(code, redirect_uri)
    body = request(:post, 'https://github.com/login/oauth/access_token', nil,
                   form: { client_id: @client_id, client_secret: @client_secret,
                           code: code, redirect_uri: redirect_uri })
    body['access_token'] || raise(Error, "GitHub did not return a token: #{body['error']}")
  end

  def request(method, url, token, form: nil, allow_404: false)
    uri = URI(url)
    req = method == :post ? Net::HTTP::Post.new(uri) : Net::HTTP::Get.new(uri)
    req['Accept'] = 'application/json'
    req['User-Agent'] = 'primer-spec-preview'
    req['Authorization'] = "Bearer #{token}" if token
    req.set_form_data(form) if form
    res = Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 5, read_timeout: 10) { |h| h.request(req) }
    return nil if allow_404 && res.code == '404'
    raise Error, "GitHub returned #{res.code} for #{uri.host}#{uri.path}" unless res.is_a?(Net::HTTPSuccess)

    JSON.parse(res.body)
  end
end
