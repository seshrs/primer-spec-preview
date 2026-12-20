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

class PreviewServer < Sinatra::Base
  ROOT_DIR = File.realpath(__dir__)
  PREVIEWS_DIR = File.join(ROOT_DIR, 'previews')

  # Maps repo full names to the secret that must accompany every call to
  # /upload-site-preview for that repo.
  # {[repo: string]: string}
  UPLOAD_APP_SECRETS = JSON.parse(ENV.fetch('UPLOAD_APP_SECRETS', '{}')).freeze

  # Matches `owner/repo` (and each `owner` or `repo` segment on its own).
  NAME_SEGMENT = /[A-Za-z0-9\-._]+/.freeze
  REPO_NAME = %r{\A#{NAME_SEGMENT}/#{NAME_SEGMENT}\z}.freeze

  configure do
    set :port, Integer(ENV.fetch('PORT', 3000))
    set :bind, '0.0.0.0'
    set :logging, true
    # Only answer requests for our own hostnames (Sinatra 4.1+ host check).
    set :host_authorization, {
      permitted_hosts: ENV.fetch('ALLOWED_HOSTS', 'sesh.rs,preview.sesh.rs').split(',').map(&:strip)
    }
  end

  configure :development do
    set :logging, Logger::DEBUG
  end

  get '/' do
    redirect 'https://github.com/seshrs/primer-spec-preview'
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
    pass if request.path_info.start_with?('/previews')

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

    expected_secret = repo.is_a?(String) ? UPLOAD_APP_SECRETS[repo] : nil
    unless expected_secret && app_secret.is_a?(String) && pr_number.is_a?(String) &&
           Rack::Utils.secure_compare(expected_secret, app_secret)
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

  # Run this file directly with `ruby server.rb`, or with Rack via config.ru.
  run! if __FILE__ == $PROGRAM_NAME
end
