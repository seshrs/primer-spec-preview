# frozen_string_literal: true

require 'tmpdir'
ENV['APP_ENV'] = 'test'
ENV['DATA_DIR'] = Dir.mktmpdir('preview-data')
ENV['PREVIEWS_DIR'] = Dir.mktmpdir('preview-sites')
ENV['ALLOWED_HOSTS'] = 'example.org'
ENV['ALLOWED_ORGS'] = 'goodorg'
ENV['ALLOWED_USERS'] = 'alice'
ENV['UPLOAD_APP_SECRETS'] = '{"legacy/repo":"legacy-secret","goodorg/legacy":"old-secret","otherorg/hidden":"x"}'
ENV['SESSION_SECRET'] = 'x' * 64

require 'minitest/autorun'
require 'rack/test'
require_relative '../server'

# Stands in for GitHub: the OAuth `code` is "<login>:<comma-separated orgs>".
class FakeOAuth
  def configured? = true
  def client_id = "test-client-id"
  def authorize_url(state, _redirect) = "https://github.test/authorize?state=#{state}"

  def identify(code, _redirect, allowed_orgs)
    login, orgs, restricted = code.split(':', 3)
    [login, orgs.to_s.split(',') & allowed_orgs, restricted.to_s.split(',')]
  end
end

class ServerTest < Minitest::Test
  include Rack::Test::Methods

  def app = PreviewServer

  def setup
    PreviewServer.set :oauth, FakeOAuth.new
    %w[repos.json users.json].each { |f| FileUtils.rm_f(File.join(PreviewServer::DATA_DIR, f)) }
    header 'Host', 'example.org'
  end

  def sign_in(login, orgs = '')
    get '/auth/login'
    state = Rack::Utils.parse_query(URI(last_response['Location']).query)['state']
    get '/auth/callback', code: "#{login}:#{orgs}", state: state
    get '/manage'
    last_response.body[/name="csrf" value="([0-9a-f]+)"/, 1]
  end

  def upload(repo, secret, pr = '1')
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, 'index.html'), '<h1>hi</h1>')
      tar = File.join(dir, 'site.tar.gz')
      system('tar', '-czf', tar, '-C', dir, 'index.html', exception: true)
      post '/upload-site-preview', repo: repo, app_secret: secret, pr_number: pr,
                                   site: Rack::Test::UploadedFile.new(tar, 'application/gzip', original_filename: 'site.tar.gz')
    end
  end

  def test_home_page
    get '/'
    assert_equal 200, last_response.status
    assert_includes last_response.body, 'Primer Spec Preview'
    # Sign-in is a single-click button straight to GitHub, and the home page
    # does not reveal who is allowlisted.
    assert_includes last_response.body, '<form method="get" action="/auth/login"><button>Sign in with GitHub</button></form>'
    refute_includes last_response.body, 'goodorg'
    refute_includes last_response.body, 'alice'
    get '/manage'
    refute_includes last_response.body, 'goodorg'
    get '/logo.png'
    assert_equal 200, last_response.status
  end

  def test_anonymous_cannot_manage
    get '/manage'
    assert_includes last_response.body, 'Sign in with GitHub'
    post '/manage/repos', repo: 'goodorg/x'
    assert_equal 401, last_response.status
  end

  def test_non_allowlisted_user_is_rejected
    get '/auth/login'
    state = Rack::Utils.parse_query(URI(last_response['Location']).query)['state']
    get '/auth/callback', code: 'mallory:badorg', state: state
    assert_equal 403, last_response.status
    assert_includes last_response.body, 'seshrs@umich.edu'
    refute_includes last_response.body, 'goodorg'
    get '/manage'
    assert_includes last_response.body, 'Sign in with GitHub' # not left signed in
  end

  def test_signed_in_get_pages_need_no_csrf_token
    csrf = sign_in('bob', 'goodorg')
    post '/manage/repos', repo: 'goodorg/site', csrf: csrf
    get '/manage/users'
    assert_equal 200, last_response.status
    get '/manage/repos/goodorg/site'
    assert_equal 200, last_response.status
  end

  def test_explains_when_an_org_has_not_approved_the_oauth_app
    sign_in('alice', '') # allowed, but membership of goodorg couldn't be read
    get '/auth/login'
    state = Rack::Utils.parse_query(URI(last_response['Location']).query)['state']
    get '/auth/callback', code: 'alice::goodorg', state: state
    get '/manage'
    assert_includes last_response.body, 'github.com/settings/connections/applications/'
    assert_includes last_response.body, 'goodorg'
  end

  def test_no_oauth_hint_when_nothing_is_restricted
    sign_in('bob', 'goodorg')
    get '/manage'
    refute_includes last_response.body, 'settings/connections/applications'
  end

  def test_admin_can_register_repos_in_any_allowed_org_without_membership
    csrf = sign_in('alice') # bootstrap admin, member of no orgs
    post '/manage/repos', repo: 'goodorg/site', csrf: csrf
    assert_equal 302, last_response.status
    post '/manage/repos', repo: 'otherorg/site', csrf: csrf # not an allowed org
    assert_equal 403, last_response.status
    get '/manage'
    assert_includes last_response.body, 'goodorg/site'
    assert_includes last_response.body, 'goodorg/legacy' # admins see the org's repos
  end

  def test_non_admin_non_member_cannot_register_in_an_org
    admin_csrf = sign_in('alice')
    invite(admin_csrf, 'carol')
    clear_cookies
    csrf = sign_in('carol')
    post '/manage/repos', repo: 'goodorg/site', csrf: csrf
    assert_equal 403, last_response.status
  end

  def test_registering_an_existing_repo_says_already_registered
    csrf = sign_in('bob', 'goodorg')
    post '/manage/repos', repo: 'goodorg/legacy', csrf: csrf # configured via UPLOAD_APP_SECRETS
    assert_equal 409, last_response.status
    assert_includes last_response.body, 'already registered'
    post '/manage/repos', repo: 'goodorg/site', csrf: csrf
    post '/manage/repos', repo: 'GoodOrg/Site', csrf: csrf
    assert_equal 409, last_response.status
  end

  def test_posts_still_require_csrf_token
    sign_in('bob', 'goodorg')
    post '/manage/users/invite', login: 'gina'
    assert_equal 403, last_response.status
    post '/manage/users/revoke', login: 'gina'
    assert_equal 403, last_response.status
    post '/manage/previews/delete', repo: 'goodorg/site', pr: '1'
    assert_equal 403, last_response.status
    post '/manage/repos/rotate', repo: 'goodorg/site'
    assert_equal 403, last_response.status
  end

  def test_user_sees_all_allowlisted_repos_in_their_orgs
    csrf = sign_in('bob', 'goodorg')
    post '/manage/repos', repo: 'goodorg/site', csrf: csrf
    get '/manage'
    body = last_response.body
    assert_includes body, 'goodorg/site'
    assert_includes body, 'goodorg/legacy' # configured via UPLOAD_APP_SECRETS
    refute_includes body, 'otherorg/hidden'
    refute_includes body, 'legacy/repo'

    # A teammate who registered nothing still sees the org's repos
    clear_cookies
    sign_in('carol', 'goodorg')
    get '/manage'
    assert_includes last_response.body, 'goodorg/site'
  end

  def test_bad_oauth_state_is_rejected
    get '/auth/login'
    get '/auth/callback', code: 'alice:', state: 'forged'
    assert_equal 400, last_response.status
  end

  def test_org_member_registers_repo_and_uploads
    csrf = sign_in('bob', 'goodorg,otherorg')
    post '/manage/repos', repo: 'goodorg/site', csrf: csrf
    assert_equal 302, last_response.status
    get '/manage'
    secret = last_response.body[%r{<pre>([\w-]{40,})</pre>}, 1]
    refute_nil secret

    upload('goodorg/site', secret)
    assert_equal 200, last_response.status
    get '/previews/goodorg/site/1/'
    assert_includes last_response.body, 'hi'

    upload('goodorg/site', 'wrong')
    assert_equal 403, last_response.status

    post '/manage/previews/delete', repo: 'goodorg/site', pr: '1', csrf: csrf
    get '/previews/goodorg/site/1/'
    assert_equal 404, last_response.status
  end

  def test_secret_is_not_stored_in_plaintext
    csrf = sign_in('bob', 'goodorg')
    post '/manage/repos', repo: 'goodorg/site', csrf: csrf
    get '/manage'
    secret = last_response.body[%r{<pre>([\w-]{40,})</pre>}, 1]
    refute_includes File.read(File.join(PreviewServer::DATA_DIR, 'repos.json')), secret
  end

  def test_requires_csrf_token
    sign_in('bob', 'goodorg')
    post '/manage/repos', repo: 'goodorg/site'
    assert_equal 403, last_response.status
  end

  def test_cannot_register_outside_own_orgs
    csrf = sign_in('bob', 'goodorg')
    post '/manage/repos', repo: 'otherorg/site', csrf: csrf
    assert_equal 403, last_response.status
  end

  def test_invited_user_manages_own_account_only
    admin_csrf = sign_in('alice')
    invite(admin_csrf, 'dana')
    clear_cookies
    csrf = sign_in('dana')
    post '/manage/repos', repo: 'dana/site', csrf: csrf
    assert_equal 302, last_response.status
    post '/manage/repos', repo: 'goodorg/site', csrf: csrf
    assert_equal 403, last_response.status
  end

  def test_rotate_invalidates_old_secret
    csrf = sign_in('bob', 'goodorg')
    post '/manage/repos', repo: 'goodorg/site', csrf: csrf
    get '/manage'
    old = last_response.body[%r{<pre>([\w-]{40,})</pre>}, 1]
    post '/manage/repos/rotate', repo: 'goodorg/site', csrf: csrf
    get '/manage'
    new = last_response.body[%r{<pre>([\w-]{40,})</pre>}, 1]
    upload('goodorg/site', old)
    assert_equal 403, last_response.status
    upload('goodorg/site', new)
    assert_equal 200, last_response.status
  end

  def test_legacy_env_secret_still_works
    upload('legacy/repo', 'legacy-secret')
    assert_equal 200, last_response.status
  end

  def test_previews_are_sandboxed
    csrf = sign_in('bob', 'goodorg')
    post '/manage/repos', repo: 'goodorg/site', csrf: csrf
    get '/manage'
    secret = last_response.body[%r{<pre>([\w-]{40,})</pre>}, 1]
    upload('goodorg/site', secret)
    %w[/previews/goodorg/site/1/ /previews/goodorg/site/1/index.html].each do |path|
      get path
      assert_equal 200, last_response.status
      csp = last_response['Content-Security-Policy']
      assert_match(/\Asandbox /, csp)
      assert_includes csp, 'allow-scripts'
      refute_includes csp, 'allow-same-origin'
    end
    get '/manage'
    assert_nil last_response['Content-Security-Policy'] # the UI itself is not sandboxed
  end

  def test_preview_path_traversal_is_blocked
    get '/previews/..%2f..%2fserver.rb'
    assert_equal 404, last_response.status
  end

  def test_html_is_escaped
    csrf = sign_in('bob', 'goodorg')
    post '/manage/repos', repo: 'goodorg/<script>', csrf: csrf
    assert_equal 400, last_response.status
  end

  def invite(csrf, login, role = nil)
    post '/manage/users/invite', login: login, role: role, csrf: csrf
  end

  def test_invite_chain_and_cascading_revoke
    admin_csrf = sign_in('alice') # bootstrap admin
    invite(admin_csrf, 'carol')
    assert_equal 302, last_response.status

    # carol (a plain user) invites dave
    clear_cookies
    carol_csrf = sign_in('carol')
    refute_nil carol_csrf
    invite(carol_csrf, 'dave')
    assert_equal 302, last_response.status
    # but cannot create admins
    invite(carol_csrf, 'erin', 'admin')
    assert_equal 403, last_response.status
    # and can register under her own account only
    post '/manage/repos', repo: 'carol/site', csrf: carol_csrf
    assert_equal 302, last_response.status
    post '/manage/repos', repo: 'dave/site', csrf: carol_csrf
    assert_equal 403, last_response.status

    # dave works and cannot revoke his inviter
    clear_cookies
    dave_csrf = sign_in('dave')
    refute_nil dave_csrf
    post '/manage/users/revoke', login: 'carol', csrf: dave_csrf
    assert_equal 403, last_response.status

    # admin revokes carol, which also revokes dave
    clear_cookies
    admin_csrf = sign_in('alice')
    post '/manage/users/revoke', login: 'carol', csrf: admin_csrf
    assert_equal 302, last_response.status
    assert_nil PreviewServer.user_store.get('carol')
    assert_nil PreviewServer.user_store.get('dave')
  end

  def test_revoked_session_loses_access_immediately
    admin_csrf = sign_in('alice')
    invite(admin_csrf, 'carol')
    clear_cookies
    carol_csrf = sign_in('carol')
    # carol's session is live; revoke her out-of-band
    PreviewServer.user_store.revoke('carol')
    post '/manage/repos', repo: 'carol/site', csrf: carol_csrf
    assert_equal 401, last_response.status
  end

  def test_user_can_only_revoke_own_invitees
    admin_csrf = sign_in('alice')
    invite(admin_csrf, 'carol')
    invite(admin_csrf, 'frank')
    clear_cookies
    carol_csrf = sign_in('carol')
    post '/manage/users/revoke', login: 'frank', csrf: carol_csrf
    assert_equal 403, last_response.status
  end

  def test_cannot_revoke_bootstrap_admin_or_reinvite
    csrf = sign_in('alice')
    post '/manage/users/revoke', login: 'alice', csrf: csrf
    assert_equal 403, last_response.status
    invite(csrf, 'alice')
    assert_equal 409, last_response.status
  end

  def test_org_member_can_invite
    csrf = sign_in('bob', 'goodorg')
    invite(csrf, 'gina')
    assert_equal 302, last_response.status
    assert_equal 'bob', PreviewServer.user_store.get('gina')['invited_by']
  end
end
