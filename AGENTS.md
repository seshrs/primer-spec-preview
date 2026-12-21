# AGENTS.md

Standalone Sinatra server that stores and serves static site previews. It is the backend for [`seshrs/upload-to-primer-spec-preview`](https://github.com/seshrs/upload-to-primer-spec-preview). It is **not** a GitHub App (that integration was removed), so don't reintroduce webhooks, Octokit or JWT auth.

## Layout
- `server.rb` — routes for uploads, preview serving and the `/manage` UI (`PreviewServer`). `config.ru` runs it.
- `lib/repo_store.rb` — registered repos (JSON file, secrets stored as SHA-256). `lib/user_store.rb` — invited users and the invite tree (admin/user roles). `lib/github_oauth.rb` — OAuth sign-in. `views/` — ERB templates styled with vendored [Pico CSS](https://picocss.com) 2.1.1 (`public/pico.min.css`, MIT) plus `public/app.css`.
- `test/` — minitest + rack-test; GitHub is faked.
- `previews/` — uploaded sites, gitignored. Never commit its contents.
- `cleanup_expired_site_previews.sh`, `build_primer_spec_nightly.sh` — server-side ops scripts (Linux/GNU userland).

## Commands
- Install: `bundle install` (Ruby 3.2+; `.ruby-version` pins 3.3).
- Run: `UPLOAD_APP_SECRETS='{"owner/repo":"secret"}' bundle exec ruby server.rb` (port 3000, or `PORT`).
- Syntax check: `ruby -c server.rb`. Tests: `bundle exec rake test`.

## Rules when changing the code
- **No shell interpolation of request data.** Use `File.realpath`, `Open3` or array-form commands. A past `realpath #{path}` call was a command injection.
- **Never `Dir.chdir`.** It is process-global and unsafe with a threaded server. Use absolute paths based on `PREVIEWS_DIR`.
- Any file served from `/previews/*` must resolve (via `File.realpath`) inside `PREVIEWS_DIR`.
- Don't log `app_secret`. Compare secrets with `Rack::Utils.secure_compare`.
- Uploads are extracted to a staging dir and then moved into place, so a failed upload never destroys an existing preview.
- `/manage` GET routes need only a signed-in user (`require_user!` skips CSRF for GET/HEAD). All state-changing routes need `require_user!` (session + CSRF) and `require_org_access!`. Escape all output with `h`. Plaintext upload secrets must never be stored or logged.
- Previews are untrusted and share an origin with `/manage`; this risk is accepted for now (see README, Known risks). Don't add cookie-dependent behavior to previews, and prefer fixing it by serving previews from a separate host.
- Preserve query strings in redirects. Asset URLs rely on cache-busting params.
