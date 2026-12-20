# frozen_string_literal: true

# Primer Spec Preview server.
#
# Stores and serves static site previews that are uploaded by CI
# (see https://github.com/seshrs/upload-to-primer-spec-preview).

require 'fileutils'
require 'json'
require 'logger'
require 'open3'
require 'securerandom'
require 'sinatra/base'
require 'dotenv/load' # Manages environment variables
require_relative 'lib/repo_store'
require_relative 'lib/github_oauth'
require_relative 'lib/user_store'

class PreviewServer < Sinatra::Base
  ROOT_DIR = File.realpath(__dir__)
  PREVIEWS_DIR = begin
    dir = File.expand_path(ENV.fetch('PREVIEWS_DIR', File.join(ROOT_DIR, 'previews')))
    FileUtils.mkdir_p(dir)
    File.realpath(dir)
  end

  # Legacy: maps repo full names to a plaintext secret that must accompany
  # every call to /upload-site-preview for that repo. New repos are registered
  # through the /manage UI instead (see RepoStore).
  # {[repo: string]: string}
  UPLOAD_APP_SECRETS = JSON.parse(ENV.fetch('UPLOAD_APP_SECRETS', '{}')).freeze

  # GitHub orgs whose members may register repos via the /manage UI.
  ALLOWED_ORGS = ENV.fetch('ALLOWED_ORGS', 'eecs280staff,eecs370staff,eecs485staff')
                    .split(',').map(&:strip).reject(&:empty?).freeze

  # Bootstrap admins: GitHub users who may always use the /manage UI and
  # manage everyone's invites. Other individual users are invited from the UI
  # (see UserStore) and can register repos under their own account.
  ALLOWED_USERS = ENV.fetch('ALLOWED_USERS', '')
                     .split(',').map(&:strip).reject(&:empty?).freeze

  # Public URL of this server; used for the OAuth callback and setup snippets.
  BASE_URL = ENV.fetch('BASE_URL', 'https://preview.sesh.rs').chomp('/')

  DATA_DIR = File.expand_path(ENV.fetch('DATA_DIR', File.join(ROOT_DIR, 'data')))

  # Applied to every file served under /previews/*.
  PREVIEW_CSP = 'sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox ' \
                'allow-modals allow-downloads'

  # Matches `owner/repo` (and each `owner` or `repo` segment on its own).
  NAME_SEGMENT = /[A-Za-z0-9\-._]+/.freeze
  REPO_NAME = %r{\A#{NAME_SEGMENT}/#{NAME_SEGMENT}\z}.freeze

  configure do
    set :port, Integer(ENV.fetch('PORT', 3000))
    set :bind, '0.0.0.0'
    set :logging, true
    # Only answer requests for our own hostnames (Sinatra 4.1+ host check).
    enable :sessions
    set :session_secret, ENV.fetch('SESSION_SECRET') { SecureRandom.hex(64) }
    set :sessions, key: 'preview.session', httponly: true, same_site: :lax,
                   secure: ENV.fetch('COOKIE_SECURE', production? ? 'true' : 'false') == 'true',
                   expire_after: 12 * 60 * 60
    set :user_store, UserStore.new(File.join(DATA_DIR, 'users.json'))
    set :repo_store, RepoStore.new(File.join(DATA_DIR, 'repos.json'))
    set :oauth, GitHubOAuth.new(client_id: ENV['GITHUB_OAUTH_CLIENT_ID'],
                                client_secret: ENV['GITHUB_OAUTH_CLIENT_SECRET'])
    set :host_authorization, {
      permitted_hosts: ENV.fetch('ALLOWED_HOSTS', 'sesh.rs,preview.sesh.rs').split(',').map(&:strip)
    }
  end

  configure :development do
    set :logging, Logger::DEBUG
  end

  get '/' do
    erb :home
  end

  get '/robots.txt' do
    content_type :text
    "User-Agent: *\nDisallow: /"
  end

  # Default route filter: Check if we actually need to serve an asset from a
  # site preview. If not, do nothing.
  # For instance:
  #   request URL: /assets/fonts/custom.ttf?t9kuy8
  #   HTTP referrer: https://preview.sesh.rs/previews/eecs280staff/eecs280.org/168/assets/css/style.css
  # Then internally "redirect" to:
  #   /previews/eecs280staff/eecs280.org/168/assets/fonts/custom.ttf?t9kuy8
  before do
    pass unless request.get? || request.head?
    pass if request.referrer.nil?
    pass if request.path_info.start_with?('/previews', '/manage', '/auth')

    match = request.referrer.match(
      %r{\A(?:https://preview\.sesh\.rs)?/previews/(#{NAME_SEGMENT}/#{NAME_SEGMENT})/(\d+)(?:/|\z)}
    )
    pass if match.nil?
    repo, pr = match.captures

    request_path = request.path_info
    # If the path starts with `/pages/*` and that path doesn't exist, remove it
    if request_path.start_with?('/pages/')
      pass if File.directory?(File.join(PREVIEWS_DIR, request_path))

      inner = request_path.match(%r{\A/pages/#{NAME_SEGMENT}/#{NAME_SEGMENT}(/.*)\z})
      request_path = inner[1] if inner
    end

    new_path = "/previews/#{repo}/#{pr}#{request_path}"
    new_path += "?#{request.query_string}" unless request.query_string.empty?
    logger.info "Redirecting from #{request.path_info} to #{new_path}"
    redirect new_path
  end

  # Custom preview routing logic (because we need to add trailing slashes if needed)
  get '/previews/*' do |splat|
    path = begin
      File.realpath(File.join(PREVIEWS_DIR, splat))
    rescue SystemCallError, ArgumentError
      halt 404
    end
    # Never serve anything outside the previews directory
    halt 404 unless path == PREVIEWS_DIR || path.start_with?("#{PREVIEWS_DIR}/")

    # Allow any website to embed files from the Preview directory
    headers 'Access-Control-Allow-Origin' => '*'
    # Previews are untrusted PR content served from the same origin as the
    # /manage UI. Sandboxing without `allow-same-origin` gives each preview an
    # opaque origin, so its scripts can't read /manage or act as a signed-in
    # user. (Side effect: cookies and localStorage are unavailable to previews.)
    headers 'Content-Security-Policy' => PREVIEW_CSP

    return send_file(path) unless File.directory?(path)

    # If it's a directory, check whether to add trailing slash
    unless request.path_info.end_with?('/')
      query = request.query_string.empty? ? '' : "?#{request.query_string}"
      redirect "#{request.path_info}/#{query}"
    end

    # Serve either index.html or index.htm
    index = %w[index.html index.htm].map { |f| File.join(path, f) }.find { |f| File.file?(f) }
    halt 404 unless index
    send_file(index)
  end

  post '/upload-site-preview' do
    repo = params[:repo]
    app_secret = params[:app_secret]
    pr_number = params[:pr_number]

    logger.info "/upload-site-preview: called with #{repo.inspect}, #{pr_number.inspect}"

    unless repo.is_a?(String) && app_secret.is_a?(String) && pr_number.is_a?(String) &&
           valid_upload_secret?(repo, app_secret)
      logger.info '  invalid request, returning 403'
      halt 403
    end

    unless pr_number.length < 20
      logger.info "  PR number should be <20 chars long; received: #{pr_number}"
      halt 400
    end
    pr_number = pr_number.gsub(/[^0-9A-Za-z.\-]/, '_')

    # Defense in depth: the repo name is a key in our secrets, but make sure
    # it can never escape the previews directory.
    halt 400 unless repo.match?(REPO_NAME) && repo.split('/').none? { |s| s.start_with?('.') }
    halt 400 if pr_number.start_with?('.')

    # Check that a .tar.gz file is included
    upload = params[:site]
    unless upload.is_a?(Hash) && upload[:tempfile] && upload[:filename].to_s.end_with?('.tar.gz')
      logger.info '  bad file uploaded'
      halt 400
    end

    # Extract into a temporary directory first, so that a bad upload never
    # clobbers an existing preview.
    preview_dir = File.join(PREVIEWS_DIR, repo, pr_number)
    staging_dir = File.join(PREVIEWS_DIR, ".staging-#{SecureRandom.hex(8)}")
    begin
      FileUtils.mkdir_p(staging_dir)
      _, err, status = Open3.capture3(
        'tar', '-xzf', upload[:tempfile].path, '-C', staging_dir
      )
      unless status.success?
        logger.info "  tar failed: #{err}"
        halt 400
      end

      FileUtils.mkdir_p(File.dirname(preview_dir))
      FileUtils.rm_rf(preview_dir)
      FileUtils.mv(staging_dir, preview_dir)
    ensure
      FileUtils.rm_rf(staging_dir)
    end

    200
  end

  # ---------------------------------------------------------------------------
  # Self-service UI: GitHub-authenticated members of ALLOWED_ORGS can register
  # repos (and get an upload secret), manage previews, and see setup steps.
  # ---------------------------------------------------------------------------

  get '/auth/login' do
    halt 503, 'GitHub sign-in is not configured.' unless settings.oauth.configured?

    session[:oauth_state] = SecureRandom.hex(16)
    redirect settings.oauth.authorize_url(session[:oauth_state], "#{BASE_URL}/auth/callback")
  end

  get '/auth/callback' do
    state = session.delete(:oauth_state)
    unless state && params[:state].is_a?(String) && params[:code].is_a?(String) &&
           Rack::Utils.secure_compare(state, params[:state])
      halt 400, 'Invalid sign-in attempt. Please try again.'
    end

    begin
      login, orgs, restricted = settings.oauth.identify(params[:code], "#{BASE_URL}/auth/callback", ALLOWED_ORGS)
    rescue GitHubOAuth::Error, SystemCallError, Timeout::Error, SocketError => e
      logger.warn "OAuth failed: #{e.message}"
      halt 502, 'Could not sign in with GitHub. Please try again.'
    end
    session.clear
    session[:login] = login
    session[:orgs] = orgs
    session[:restricted_orgs] = restricted
    if current_owners.empty?
      session.clear
      halt 403, erb(:forbidden, locals: { login: login })
    end

    session[:csrf] = SecureRandom.hex(32)
    redirect '/manage'
  end

  post '/auth/logout' do
    require_csrf!
    session.clear
    redirect '/manage'
  end

  get '/manage' do
    return erb(:login) unless signed_in?

    erb :manage, locals: {
      repos: visible_repos,
      new_secret: session.delete(:new_secret),
      restricted_orgs: session[:restricted_orgs] || [],
      oauth_settings_url: "https://github.com/settings/connections/applications/#{settings.oauth.client_id}"
    }
  end

  post '/manage/repos' do
    require_user!
    repo = params[:repo].to_s.strip
    halt 400, 'Enter a repo as owner/name.' unless valid_repo_name?(repo)
    require_org_access!(repo)

    # Repos configured via UPLOAD_APP_SECRETS count as registered too.
    halt 409, "#{repo} is already registered." if UPLOAD_APP_SECRETS.keys.any? { |r| r.casecmp?(repo) }

    begin
      secret = settings.repo_store.register(repo, session[:login])
    rescue RepoStore::AlreadyRegistered
      halt 409, "#{repo} is already registered."
    end
    session[:new_secret] = { repo: repo, secret: secret }
    redirect '/manage'
  end

  post '/manage/repos/rotate' do
    require_user!
    repo = params[:repo].to_s
    halt 400 unless valid_repo_name?(repo)
    require_org_access!(repo)

    begin
      secret = settings.repo_store.rotate(repo)
    rescue RepoStore::NotRegistered
      halt 404
    end
    session[:new_secret] = { repo: repo, secret: secret }
    redirect '/manage'
  end

  post '/manage/repos/delete' do
    require_user!
    repo = params[:repo].to_s
    halt 400 unless valid_repo_name?(repo)
    require_org_access!(repo)

    settings.repo_store.remove(repo)
    redirect '/manage'
  end

  get '/manage/repos/:owner/:name' do
    require_user!
    repo = "#{params[:owner]}/#{params[:name]}"
    halt 404 unless valid_repo_name?(repo)
    require_org_access!(repo)
    halt 404 unless settings.repo_store.registered?(repo) || UPLOAD_APP_SECRETS.key?(repo)

    erb :repo, locals: { repo: repo, previews: list_previews(repo) }
  end

  post '/manage/previews/delete' do
    require_user!
    repo = params[:repo].to_s
    pr = params[:pr].to_s
    halt 400 unless valid_repo_name?(repo) && valid_pr_dir?(pr)
    require_org_access!(repo)

    FileUtils.rm_rf(File.join(PREVIEWS_DIR, repo, pr))
    redirect "/manage/repos/#{repo}"
  end

  get '/manage/users' do
    require_user!
    erb :users, locals: { users: settings.user_store.list(session[:login], all: admin?),
                          bootstrap_admins: admin? ? ALLOWED_USERS : [] }
  end

  post '/manage/users/invite' do
    require_user!
    login = params[:login].to_s.strip.delete_prefix('@')
    role = params[:role] == 'admin' ? 'admin' : 'user'
    halt 400, 'Enter a valid GitHub username.' unless login.match?(UserStore::LOGIN_FORMAT)
    halt 403, 'Only admins can invite admins.' if role == 'admin' && !admin?
    halt 409, "#{h login} already has access." if bootstrap_admin?(login) || settings.user_store.get(login)

    settings.user_store.invite(login, role, session[:login])
    redirect '/manage/users'
  end

  post '/manage/users/revoke' do
    require_user!
    login = params[:login].to_s
    halt 400 unless login.match?(UserStore::LOGIN_FORMAT)
    halt 403, 'Bootstrap admins can only be changed in the server config.' if bootstrap_admin?(login)
    halt 404 unless settings.user_store.get(login)
    unless admin? || settings.user_store.descendant?(login, session[:login])
      halt 403, 'You can only revoke users you invited (directly or indirectly).'
    end

    settings.user_store.revoke(login)
    redirect '/manage/users'
  end

  helpers do
    def h(text)
      Rack::Utils.escape_html(text.to_s)
    end

    # Evaluated on every request, so revoking a user takes effect immediately.
    def signed_in?
      !session[:login].nil? && !current_owners.empty?
    end

    # Owners (orgs, plus the user's own account if individually allowed) whose
    # repos the signed-in user may manage.
    def current_owners
      return [] unless session[:login]

      owners = (session[:orgs] || []).dup
      owners << session[:login] if bootstrap_admin?(session[:login]) || settings.user_store.get(session[:login])
      # Admins can manage repos in every allowlisted org, whether or not GitHub
      # lets us read their membership of it.
      owners.concat(ALLOWED_ORGS) if admin?
      owners.uniq { |o| o.downcase }
    end

    def bootstrap_admin?(login)
      ALLOWED_USERS.any? { |u| u.casecmp?(login) }
    end

    def current_role
      return 'admin' if bootstrap_admin?(session[:login])

      settings.user_store.get(session[:login])&.fetch('role') == 'admin' ? 'admin' : 'user'
    end

    def admin?
      current_role == 'admin'
    end

    def csrf_token
      session[:csrf] ||= SecureRandom.hex(32)
    end

    # Requires a signed-in user. State-changing requests must also carry the
    # CSRF token (GET/HEAD are safe and are linked to without one).
    def require_user!
      halt 401, 'Please sign in.' unless signed_in?
      require_csrf! unless request.get? || request.head?
    end

    def require_csrf!
      token = params[:csrf].to_s
      return if !token.empty? && Rack::Utils.secure_compare(csrf_token, token)

      halt 403, 'Invalid or missing CSRF token.'
    end

    def valid_repo_name?(repo)
      repo.match?(REPO_NAME) && repo.split('/').none? { |part| part.start_with?('.') }
    end

    def valid_pr_dir?(name)
      name.match?(/\A[0-9A-Za-z_\-][0-9A-Za-z._\-]*\z/)
    end

    # The signed-in user must be (or belong to) the owner of the repo.
    def require_org_access!(repo)
      owner = repo.split('/').first.downcase
      return if current_owners.any? { |o| o.downcase == owner }

      halt 403, "You are not allowed to manage repos under #{h(repo.split('/').first)}."
    end

    # Registered via the UI, or listed in the legacy UPLOAD_APP_SECRETS.
    def valid_upload_secret?(repo, secret)
      return true if settings.repo_store.verify(repo, secret)

      legacy = UPLOAD_APP_SECRETS[repo]
      !legacy.nil? && Rack::Utils.secure_compare(legacy, secret)
    end

    # Every allowlisted repo owned by an org (or account) the user belongs to:
    # those registered in the UI plus ones configured via UPLOAD_APP_SECRETS.
    def visible_repos
      owners = current_owners.map(&:downcase)
      registered = settings.repo_store.list(current_owners)
      known = registered.map { |repo, _| repo.downcase }
      legacy = UPLOAD_APP_SECRETS.keys
                                 .select { |repo| owners.include?(repo.split('/').first.downcase) }
                                 .reject { |repo| known.include?(repo.downcase) }
                                 .map { |repo| [repo, { 'legacy' => true }] }
      (registered + legacy).sort_by { |repo, _| repo.downcase }
    end

    def list_previews(repo)
      dir = File.join(PREVIEWS_DIR, repo)
      return [] unless File.directory?(dir)

      Dir.children(dir).select { |pr| valid_pr_dir?(pr) && File.directory?(File.join(dir, pr)) }
         .map { |pr| [pr, File.mtime(File.join(dir, pr))] }
         .sort_by { |_, mtime| -mtime.to_i }
    end

    def preview_url(repo, pr)
      "#{BASE_URL}/previews/#{repo}/#{pr}/"
    end
  end

  # Run this file directly with `ruby server.rb`, or with Rack via config.ru.
  run! if __FILE__ == $PROGRAM_NAME
end
