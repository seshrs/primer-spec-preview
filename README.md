# Primer Spec Preview

A small Sinatra server that stores and serves static site previews (for example, Jekyll sites built from pull requests). Previews are uploaded by CI using [`seshrs/upload-to-primer-spec-preview`](https://github.com/seshrs/upload-to-primer-spec-preview) and served from `/previews/<owner>/<repo>/<pr_number>/`.

## Setup

Requires Ruby 3.4+ (developed on 4.0).

```sh
bundle install
```

Configuration (via environment variables or a `.env` file):

| Variable | Description |
| --- | --- |
| `ALLOWED_ORGS` | Comma-separated GitHub orgs whose members may use the self-service UI (default `eecs280staff,eecs370staff,eecs485staff`). |
| `ALLOWED_USERS` | Comma-separated GitHub users who are **bootstrap admins**: they can always use the UI and manage everyone's invites. Everyone else is invited from the UI. |
| `GITHUB_OAUTH_CLIENT_ID`, `GITHUB_OAUTH_CLIENT_SECRET` | Credentials of a GitHub **OAuth App** (not a GitHub App) used for "Sign in with GitHub". Its callback URL must be `<BASE_URL>/auth/callback`. |
| `BASE_URL` | Public URL of the server (default `https://preview.sesh.rs`). |
| `SESSION_SECRET` | Random string of 64+ characters for signing session cookies. Set it, or users are signed out on every restart. |
| `COOKIE_SECURE` | Defaults to `true` when `APP_ENV=production`. Set to `false` to use the UI over plain HTTP. |
| `DATA_DIR` | Where `repos.json` (registered repos, hashed upload secrets) and `users.json` (invited users) live (default `./data`). |
| `PREVIEWS_DIR` | Where previews are stored (default `./previews`). |
| `UPLOAD_APP_SECRETS` | Legacy: JSON object mapping `owner/repo` to a plaintext upload secret. Still honored; new repos should use the UI. |
| `ALLOWED_HOSTS` | Comma-separated hostnames the server answers to (default `sesh.rs,preview.sesh.rs`). Set to include `localhost` for local development. |
| `PORT` | Port to listen on (default `3000`). |

```sh
bundle exec ruby server.rb   # or: bundle exec rackup
```

## Self-service UI

Visit `/manage` and sign in with GitHub. Allowlisted users and members of allowlisted orgs can register `owner/repo` repos in orgs they belong to (or, for `ALLOWED_USERS`, their own account), receive an upload secret (shown once and stored hashed), rotate or remove it, and list or delete previews. The page also shows the CI setup steps.

**People and roles.** Access comes from (a) membership in an `ALLOWED_ORGS` org, (b) being listed in `ALLOWED_USERS` (admin), or (c) being invited. Anyone with access can invite another GitHub user from `/manage/users`; invitees can register repos under their own account. Roles are `admin` (can manage repos in every allowed org even without a readable membership, invite admins, and revoke anyone) and `user` (can revoke only people they invited, directly or indirectly). Revoking someone also revokes everyone they invited, and takes effect on their next request. Bootstrap admins can only be changed via `ALLOWED_USERS`. The OAuth app requests the `read:org` scope to check org membership. **Each org must approve the OAuth app** (org Settings → Third-party access → OAuth app policy) if it restricts third-party apps; otherwise GitHub returns 403 for that org, the server logs a warning naming it, and its members won't get membership-based access (invited and `ALLOWED_USERS` users are unaffected). The `/manage` page shows affected users a banner linking to the app's page in their GitHub settings, where they can click **Grant** (or **Request**) under *Organization access*.

## Endpoints

- `POST /upload-site-preview` — multipart form with `repo`, `app_secret`, `pr_number`, and `site` (a `.tar.gz` of the built site). Replaces any existing preview for that PR.
- `GET /manage` — self-service UI (see above).
- `GET /previews/<owner>/<repo>/<pr_number>/...` — serves the preview. Previews share an origin with `/manage` (see Known risks).
- Root-relative asset requests whose `Referer` is a preview are redirected into that preview.

## Maintenance

`cleanup_expired_site_previews.sh` deletes previews untouched for 30+ days (intended for cron). `build_primer_spec_nightly.sh` builds the Primer Spec nightly preview.

## Deployment notes

- Run behind a reverse proxy (e.g. nginx or Caddy) that terminates TLS. Requests are only accepted for `ALLOWED_HOSTS`.
- Previews are stored on disk under `previews/<owner>/<repo>/<pr_number>/`, and this directory must be writable by the server user. Uploads are staged in a hidden `previews/.staging-*` directory and then moved into place.
- The referrer-based asset redirect is hardcoded to `https://preview.sesh.rs` (or a relative referrer) in `server.rb`. Update it if the domain changes.
- Schedule `cleanup_expired_site_previews.sh` with cron, run from the repo root. It needs GNU `stat` and `date`, so it works on Linux but not macOS.
- Run tests with `bundle exec rake test`. GitHub is stubbed, so also try the real sign-in flow once after deploying.
- Back up `data/` (`repos.json` and `users.json`); it is the only record of registered repos and invited users.

## Known risks

Previews are untrusted PR content served from the same origin as `/manage`, so a malicious preview's scripts could act as a signed-in user who views it. We accept this for now because previews need localStorage (Primer Spec uses it for theme settings), which a CSP `sandbox` would block. The fix is to serve previews from a separate hostname (the session cookie is host-only, so it wouldn't be sent there).
