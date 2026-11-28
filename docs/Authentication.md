# Authentication

| Method | Enabled when |
|---|---|
| Bypass | `bypass-auth` is set |
| Google | `google-client-id` and `google-client-secret` are set |

Bypass and Google cannot be combined (startup error). If neither is configured, no login routes are
registered and users cannot log in.

Every option can be set as a flag, an env var, or a key in the JSON config file. The Google client ID and
secret can also be read from a file using their `-file` variant (env `..._FILE`, JSON `..._file`).

## Bypass

Every request is treated as the first user, created and activated if needed. Development only.

```json
{ "auth": { "bypass": true } }
```

| Flag | Env | JSON |
|---|---|---|
| `--bypass-auth` | `AUTH_BYPASS_AUTH` | `auth.bypass` |

## Google

Users log in at `/oauth/login`. Google sends users back to `google-redirect-url` (default
`http://localhost:8080/oauth/authorize`), which must be registered with Google and route to `/oauth/authorize`
on this server. Set it to the public URL when not running on localhost.

New users are created **unactivated** and must be activated by an existing activated user.

```json
{
    "auth": {
        "google": {
            "client_id_file": "server/nopush/oauthclient",
            "client_secret_file": "server/nopush/oauthsecret",
            "redirect_url": "http://localhost:8080/oauth/authorize"
        }
    }
}
```

| Flag | Env | JSON |
|---|---|---|
| `--google-client-id` | `AUTH_GOOGLE_CLIENT_ID` | `auth.google.client_id` |
| `--google-client-secret` | `AUTH_GOOGLE_CLIENT_SECRET` | `auth.google.client_secret` |
| `--google-redirect-url` | `AUTH_GOOGLE_REDIRECT_URL` | `auth.google.redirect_url` |
