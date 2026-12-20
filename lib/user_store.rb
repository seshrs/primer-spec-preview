# frozen_string_literal: true

require 'fileutils'
require 'json'
require 'securerandom'
require 'time'

# Persists individually allowed GitHub users and who invited them, forming an
# invite tree. Revoking a user also revokes everyone they (transitively)
# invited.
class UserStore
  class AlreadyAllowed < StandardError; end

  ROLES = %w[admin user].freeze
  LOGIN_FORMAT = /\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\z/.freeze

  def initialize(path)
    @path = path
    @mutex = Mutex.new
  end

  # Returns { 'login' =>, 'role' =>, 'invited_by' =>, 'invited_at' => } or nil.
  def get(login)
    @mutex.synchronize { read[key(login)] }
  end

  def invite(login, role, invited_by)
    raise ArgumentError, "invalid role #{role}" unless ROLES.include?(role)
    raise ArgumentError, 'invalid login' unless login.to_s.match?(LOGIN_FORMAT)

    @mutex.synchronize do
      data = read
      raise AlreadyAllowed, login if data.key?(key(login))

      data[key(login)] = { 'login' => login, 'role' => role, 'invited_by' => invited_by,
                           'invited_at' => Time.now.utc.iso8601 }
      write(data)
    end
  end

  def set_role(login, role)
    raise ArgumentError, "invalid role #{role}" unless ROLES.include?(role)

    @mutex.synchronize do
      data = read
      return false unless data.key?(key(login))

      data[key(login)]['role'] = role
      write(data)
    end
    true
  end

  # Removes the user and everyone they transitively invited. Returns the
  # removed logins.
  def revoke(login)
    @mutex.synchronize do
      data = read
      removed = (data.key?(key(login)) ? [data[key(login)]['login']] : []) + descendants(data, login)
      removed.each { |l| data.delete(key(l)) }
      write(data) unless removed.empty?
      removed
    end
  end

  # True if `login` was (transitively) invited by `ancestor`.
  def descendant?(login, ancestor)
    @mutex.synchronize { descendants(read, ancestor).any? { |l| l.casecmp?(login) } }
  end

  # Users `login` may manage: everyone, if `all`, else their own invite subtree.
  def list(login, all:)
    @mutex.synchronize do
      data = read
      users = all ? data.values : descendants(data, login).map { |l| data[key(l)] }
      users.sort_by { |u| u['login'].downcase }
    end
  end

  private

  def key(login)
    login.to_s.downcase
  end

  # All users transitively invited by `login` (excluding `login` itself).
  def descendants(data, login)
    result = []
    queue = [login]
    until queue.empty?
      current = queue.shift
      data.each_value do |u|
        next unless u['invited_by'].to_s.casecmp?(current)
        next if result.any? { |r| r.casecmp?(u['login']) }

        result << u['login']
        queue << u['login']
      end
    end
    result
  end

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
