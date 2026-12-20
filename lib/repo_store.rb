# frozen_string_literal: true

require 'digest'
require 'fileutils'
require 'json'
require 'securerandom'
require 'time'

# Persists the repos that are allowed to upload previews, as a JSON file.
# Upload secrets are stored only as SHA-256 digests (they are high-entropy
# random strings), so a secret can be shown once, when it is generated.
class RepoStore
  class AlreadyRegistered < StandardError; end
  class NotRegistered < StandardError; end

  def initialize(path)
    @path = path
    @mutex = Mutex.new
  end

  def self.digest(secret)
    Digest::SHA256.hexdigest(secret.to_s)
  end

  # Registers a repo and returns its new plaintext secret.
  def register(repo, user)
    secret = SecureRandom.urlsafe_base64(32)
    @mutex.synchronize do
      data = read
      raise AlreadyRegistered, repo if data.keys.any? { |r| r.casecmp?(repo) }

      data[repo] = {
        'secret_sha256' => self.class.digest(secret),
        'created_by' => user,
        'created_at' => Time.now.utc.iso8601
      }
      write(data)
    end
    secret
  end

  # Replaces the secret of a registered repo and returns the new secret.
  def rotate(repo)
    secret = SecureRandom.urlsafe_base64(32)
    @mutex.synchronize do
      data = read
      raise NotRegistered, repo unless data.key?(repo)

      data[repo]['secret_sha256'] = self.class.digest(secret)
      data[repo]['rotated_at'] = Time.now.utc.iso8601
      write(data)
    end
    secret
  end

  def remove(repo)
    @mutex.synchronize do
      data = read
      write(data) if data.delete(repo)
    end
  end

  def registered?(repo)
    @mutex.synchronize { read.key?(repo) }
  end

  def verify(repo, secret)
    entry = @mutex.synchronize { read[repo] }
    return false unless entry && secret.is_a?(String)

    Rack::Utils.secure_compare(entry['secret_sha256'], self.class.digest(secret))
  end

  # Returns [[repo, metadata], ...] for repos whose owner is in `owners`
  # (compared case-insensitively), sorted by name.
  def list(owners)
    owners = owners.map(&:downcase)
    entries = @mutex.synchronize { read }
    entries.select { |repo, _| owners.include?(repo.split('/').first.downcase) }
           .sort_by { |repo, _| repo.downcase }
           .map { |repo, meta| [repo, meta.reject { |k, _| k == 'secret_sha256' }] }
  end

  private

  def read
    JSON.parse(File.read(@path))
  rescue Errno::ENOENT
    {}
  end

  def write(data)
    FileUtils.mkdir_p(File.dirname(@path))
    tmp = "#{@path}.#{SecureRandom.hex(4)}.tmp"
    File.write(tmp, JSON.pretty_generate(data), perm: 0o600)
    File.rename(tmp, @path)
  end
end
