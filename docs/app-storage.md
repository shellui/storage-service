---
description: Per-app JSON documents and files, scoped to the company or to the signed-in user.
---

# App storage

Each Shellui app can keep JSON documents and files in its own bucket. The first write creates that bucket. Generic `/storage/v1/object`, WebDAV, share links, grants, and MCP tools never list or open it.

Call these routes with `Authorization: Bearer your_access_token_here`. `{app_id}` is an app slug such as `notes` or `acme/notes`. `{scope}` is only `company` or `me`. The server maps `me` to the JWT `user_id`. Paths never accept another user's id.

## Scopes and layout

Inside the app bucket, objects use these logical names:

- `company/json/<key>.json` and `company/files/<path>`
- `users/<user_id>/json/<key>.json` and `users/<user_id>/files/<path>`

Every company member can read, write, and delete `company` and their own `me` data. Company owners and staff can clear `company` or `all`, and can delete the bucket. Any member can clear `me`.

A JSON `<key>` is 1 to 128 characters matching `^[A-Za-z0-9._-]+$`. Leading dots, trailing dots, and `..` are rejected (`invalid_key`). A file `<path>` is a relative path with no `..`, no leading `/`, and no null bytes.

## JSON documents

`GET /storage/v1/apps/{app_id}/data/{scope}` lists keys with `key`, `size`, `etag`, and `updated_at`.

`GET /storage/v1/apps/{app_id}/data/{scope}/{key}` returns the JSON value, metadata, and an `ETag` header. A missing key is 404.

`PUT` creates or updates the document. Send the JSON value as the body. Optional `If-Match` and `If-None-Match: *` return 412 `precondition_failed` on conflict. Optional `X-Shellui-App-Name` stores a display name on the bucket. The response is 201 on create and 200 on update, with `etag`, `size`, and `updated_at`.

`DELETE` removes the document. Optional `If-Match` applies.

The payload must be UTF-8 JSON, at most `app_max_document_bytes` (default 256 KB), and nested at most `STORAGE_APP_JSON_MAX_DEPTH` (default 32). `NaN` and `Infinity` are rejected. Each scope holds at most `app_max_keys_per_scope` keys (default 100).

## Files

`GET /storage/v1/apps/{app_id}/files/{scope}` lists files. Pass `prefix` to limit the listing.

`POST` creates a file. `PUT` replaces it. `upsert=true` lets `POST` replace. The body is raw bytes or a multipart file. Size is capped by `app_max_file_bytes` (default 25 MB).

`GET` downloads the file. `DELETE` removes one path.

## Usage, browse, clear

`GET /storage/v1/apps` lists app buckets for the company with usage. For a member, `total_bytes` and `object_count` cover `company` plus that member's `me` scope. Owners and staff also see `all_users_bytes` and company-wide totals.

`GET /storage/v1/apps/{app_id}/usage` returns `user_bytes`, `company_bytes`, `total_bytes`, and `limit_bytes`. For a member, `total_bytes` is `user_bytes` plus `company_bytes`. Owners and staff see the full bucket total.

`POST /storage/v1/apps/{app_id}/files/{scope}/delete` with `{"paths": ["a.txt"]}` removes several files. A stored file named `delete` is still available with `GET`, `PUT`, and `DELETE` on that path.

`GET /storage/v1/apps/{app_id}/browse` is a read-only listing for Files. Members see `company/` and `users/<me>/`. Owners and staff see every `users/` folder. `GET /storage/v1/apps/{app_id}/browse/{path}` downloads a visible file.

`POST /storage/v1/apps/{app_id}/clear` takes `{"scope": "me" | "company" | "all"}`. Matching objects are deleted immediately and quota is freed. An empty bucket row is removed.

`DELETE /storage/v1/apps/{app_id}/bucket` is owner or staff only. It deletes every object and the bucket row.

## Limits and errors

App objects count toward the company quota. `me` objects also count toward a per-user quota when one is set. The per-app cap is `app_max_bucket_bytes`, or `STORAGE_APP_DEFAULT_BUCKET_CAP_PERCENT` of the company quota.

Reads and writes are rate limited per company, user, and app. Defaults are 120 reads and 60 writes per 60s.

JSON errors use machine codes in `error`:

| Code | HTTP |
| --- | --- |
| `invalid_app_id`, `invalid_key`, `invalid_json`, `invalid_path`, `invalid_scope` | 400 |
| `forbidden` | 403 |
| `precondition_failed` | 412 |
| `app_document_too_large`, `app_file_too_large`, `app_key_limit`, `app_bucket_quota_exceeded`, `company_quota_exceeded`, `user_quota_exceeded` | 413 |
| `rate_limited` | 429 |

`GET /storage/v1/quota` and `GET /storage/v1/stats` include a `by_app` array so Admin and Settings can show per-app usage. `GET /storage/v1/stats` omits app object names from `recent` and `by_bucket`. MCP agents receive an empty `by_app` list. App storage writes and deletes do not emit generic storage webhooks.
