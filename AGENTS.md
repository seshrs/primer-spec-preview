# AGENTS.md

Standalone Sinatra server that stores and serves static site previews. It is the backend for [`seshrs/upload-to-primer-spec-preview`](https://github.com/seshrs/upload-to-primer-spec-preview). It is **not** a GitHub App (that integration was removed), so don't reintroduce webhooks, Octokit or JWT auth.

## Layout
- `server.rb` — the whole app (`PreviewServer`). `config.ru` runs it.
- `previews/` — uploaded sites, gitignored. Never commit its contents.
- `cleanup_expired_site_previews.sh`, `build_primer_spec_nightly.sh` — server-side ops scripts (Linux/GNU userland).

## Commands
- Install: `bundle install` (Ruby 3.2+; `.ruby-version` pins 3.3).
- Run: `UPLOAD_APP_SECRETS='{"owner/repo":"secret"}' bundle exec ruby server.rb` (port 3000, or `PORT`).
- Syntax check: `ruby -c server.rb`. There is no test suite, so verify with curl against a local server.

## Rules when changing the code
- **No shell interpolation of request data.** Use `File.realpath`, `Open3` or array-form commands. A past `realpath #{path}` call was a command injection.
- **Never `Dir.chdir`.** It is process-global and unsafe with a threaded server. Use absolute paths based on `PREVIEWS_DIR`.
- Any file served from `/previews/*` must resolve (via `File.realpath`) inside `PREVIEWS_DIR`.
- Don't log `app_secret`. Compare secrets with `Rack::Utils.secure_compare`.
- Uploads are extracted to a staging dir and then moved into place, so a failed upload never destroys an existing preview.
- Preserve query strings in redirects. Asset URLs rely on cache-busting params.
