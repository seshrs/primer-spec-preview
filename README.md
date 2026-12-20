# Primer Spec Preview

A small Sinatra server that stores and serves static site previews (for example, Jekyll sites built from pull requests). Previews are uploaded by CI using [`seshrs/upload-to-primer-spec-preview`](https://github.com/seshrs/upload-to-primer-spec-preview) and served from `/previews/<owner>/<repo>/<pr_number>/`.

## Setup

Requires Ruby 3.2+.

```sh
bundle install
```

Configuration (via environment variables or a `.env` file):

| Variable | Description |
| --- | --- |
| `UPLOAD_APP_SECRETS` | JSON object mapping `owner/repo` to the secret that uploads for that repo must present. Repos not listed cannot upload. |
| `PORT` | Port to listen on (default `3000`). |

```sh
bundle exec ruby server.rb   # or: bundle exec rackup
```

## Endpoints

- `POST /upload-site-preview` — multipart form with `repo`, `app_secret`, `pr_number`, and `site` (a `.tar.gz` of the built site). Replaces any existing preview for that PR.
- `GET /previews/<owner>/<repo>/<pr_number>/...` — serves the preview.
- Root-relative asset requests whose `Referer` is a preview are redirected into that preview.

## Maintenance

`cleanup_expired_site_previews.sh` deletes previews untouched for 30+ days (intended for cron). `build_primer_spec_nightly.sh` builds the Primer Spec nightly preview.
