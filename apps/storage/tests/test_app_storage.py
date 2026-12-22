"""Per-app JSON documents, files, isolation, quotas, and permissions."""

from __future__ import annotations

import json
from unittest.mock import patch

from django.core.cache import cache
from django.core.files.storage import default_storage
from django.db.models.query import QuerySet
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from apps.actions.company_deletion import purge_company
from apps.actions.models import ActionOutbox, ActionRule
from apps.storage.app_buckets import app_bucket_name, parse_etag_list
from apps.storage.models import (
    Bucket,
    BucketKind,
    CompanyQuota,
    StorageObject,
    UserQuota,
)
from apps.storage.stats import build_storage_stats
from apps.storage.tests.test_storage import make_token


@override_settings(
    STORAGE_BACKEND='filesystem',
    JWT_HS256_FALLBACK_SECRET='test-secret',
    ALLOW_JWT_HS256_FALLBACK=True,
    IDENTITY_JWKS_URL='http://jwks.test/.well-known/jwks.json',
    DEFAULT_COMPANY_QUOTA_BYTES=10 * 1024 * 1024,
    DEFAULT_USER_QUOTA_BYTES=0,
    STORAGE_APP_READ_RATE_LIMIT=120,
    STORAGE_APP_WRITE_RATE_LIMIT=60,
)
class AppStorageAPITests(TestCase):
    def setUp(self):
        cache.clear()
        self.client = APIClient()
        self.member = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=1, company_id=10)}'}
        self.other = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=2, company_id=10)}'}
        self.owner = {
            'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=3, company_id=10, is_company_owner=True)}'
        }
        self.foreign = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=9, company_id=11)}'}
        self.jwks_patch = patch('apps.authapi.authentication.get_jwks_client')
        mock_client = self.jwks_patch.start()
        mock_client.return_value.get_signing_key.return_value = None
        self.addCleanup(self.jwks_patch.stop)

    def _put_json(self, key, value, *, auth=None, app_id='notes', scope='me', app_name='', **headers):
        extra = {f'HTTP_{k.upper().replace("-", "_")}': v for k, v in headers.items()}
        if app_name:
            extra['HTTP_X_SHELLUI_APP_NAME'] = app_name
        return self.client.put(
            f'/storage/v1/apps/{app_id}/data/{scope}/{key}',
            data=json.dumps(value),
            content_type='application/json',
            **(auth or self.member),
            **extra,
        )

    def test_lazy_bucket_creation_and_json_crud(self):
        listed = self.client.get('/storage/v1/apps', **self.member)
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.json(), [])
        self.assertFalse(Bucket.objects.filter(kind=BucketKind.APP).exists())

        created = self._put_json('prefs', {'theme': 'dark'}, app_name='Notes')
        self.assertEqual(created.status_code, 201, created.content)
        body = created.json()
        self.assertEqual(body['key'], 'prefs')
        self.assertTrue(body['etag'])
        bucket = Bucket.objects.get(company_id=10, kind=BucketKind.APP, app_id='notes')
        self.assertEqual(bucket.name, app_bucket_name('notes'))
        self.assertEqual(bucket.app_name, 'Notes')
        self.assertNotIn('/', bucket.name)

        fetched = self.client.get('/storage/v1/apps/notes/data/me/prefs', **self.member)
        self.assertEqual(fetched.status_code, 200)
        self.assertEqual(fetched.json()['value'], {'theme': 'dark'})
        self.assertEqual(fetched['ETag'], f'"{body["etag"]}"')

        listed_keys = self.client.get('/storage/v1/apps/notes/data/me', **self.member)
        self.assertEqual(listed_keys.status_code, 200)
        self.assertEqual(listed_keys.json()[0]['key'], 'prefs')

        updated = self._put_json('prefs', {'theme': 'light'})
        self.assertEqual(updated.status_code, 200)
        self.assertNotEqual(updated.json()['etag'], body['etag'])

        deleted = self.client.delete('/storage/v1/apps/notes/data/me/prefs', **self.member)
        self.assertEqual(deleted.status_code, 200)
        missing = self.client.get('/storage/v1/apps/notes/data/me/prefs', **self.member)
        self.assertEqual(missing.status_code, 404)

    def test_slash_app_id_and_company_scope(self):
        response = self._put_json('cfg', {'ok': True}, app_id='acme/notes', scope='company')
        self.assertEqual(response.status_code, 201, response.content)
        fetched = self.client.get('/storage/v1/apps/acme/notes/data/company/cfg', **self.other)
        self.assertEqual(fetched.status_code, 200)
        self.assertEqual(fetched.json()['value'], {'ok': True})

    def test_if_match_and_if_none_match(self):
        created = self._put_json('doc', {'n': 1})
        etag = created.json()['etag']

        conflict = self._put_json('doc', {'n': 2}, **{'If-None-Match': '*'})
        self.assertEqual(conflict.status_code, 412)
        self.assertEqual(conflict.json()['error'], 'precondition_failed')

        stale = self._put_json('doc', {'n': 2}, **{'If-Match': '"deadbeef"'})
        self.assertEqual(stale.status_code, 412)
        self.assertEqual(stale.json()['error'], 'precondition_failed')

        ok = self._put_json('doc', {'n': 2}, **{'If-Match': f'"{etag}"'})
        self.assertEqual(ok.status_code, 200)

        bad_delete = self.client.delete(
            '/storage/v1/apps/notes/data/me/doc',
            **self.member,
            HTTP_IF_MATCH='"nope"',
        )
        self.assertEqual(bad_delete.status_code, 412)

    def test_key_size_depth_and_invalid_app_id(self):
        bad_key = self._put_json('..', {'a': 1})
        self.assertEqual(bad_key.status_code, 400)
        self.assertEqual(bad_key.json()['error'], 'invalid_key')

        dotted = self._put_json('.hidden', {'a': 1})
        self.assertEqual(dotted.status_code, 400)
        self.assertEqual(dotted.json()['error'], 'invalid_key')

        invalid_app = self.client.put(
            '/storage/v1/apps/Notes/data/me/prefs',
            data=b'{"a":1}',
            content_type='application/json',
            **self.member,
        )
        self.assertEqual(invalid_app.status_code, 400)
        self.assertEqual(invalid_app.json()['error'], 'invalid_app_id')

        CompanyQuota.objects.update_or_create(
            company_id=10,
            defaults={'max_bytes': 10 * 1024 * 1024, 'app_max_document_bytes': 32},
        )
        too_big = self._put_json('big', {'payload': 'x' * 64})
        self.assertEqual(too_big.status_code, 413)
        self.assertEqual(too_big.json()['error'], 'app_document_too_large')

        CompanyQuota.objects.filter(company_id=10).update(app_max_document_bytes=262144)
        nested = 1
        for _ in range(40):
            nested = {'n': nested}
        deep = self.client.put(
            '/storage/v1/apps/notes/data/me/deep',
            data=json.dumps(nested),
            content_type='application/json',
            **self.member,
        )
        self.assertEqual(deep.status_code, 400)
        self.assertEqual(deep.json()['error'], 'invalid_json')

        invalid_json = self.client.put(
            '/storage/v1/apps/notes/data/me/bad',
            data=b'{',
            content_type='application/json',
            **self.member,
        )
        self.assertEqual(invalid_json.status_code, 400)
        self.assertEqual(invalid_json.json()['error'], 'invalid_json')

    def test_key_limit_and_quotas(self):
        CompanyQuota.objects.update_or_create(
            company_id=10,
            defaults={
                'max_bytes': 10 * 1024 * 1024,
                'app_max_keys_per_scope': 1,
                'app_max_file_bytes': 16,
                'app_max_bucket_bytes': 40,
            },
        )
        first = self._put_json('one', {'a': 1})
        self.assertEqual(first.status_code, 201, first.content)
        second = self._put_json('two', {'b': 2})
        self.assertEqual(second.status_code, 413)
        self.assertEqual(second.json()['error'], 'app_key_limit')

        too_big_file = self.client.put(
            '/storage/v1/apps/notes/files/me/big.bin',
            data=b'x' * 32,
            content_type='application/octet-stream',
            **self.member,
        )
        self.assertEqual(too_big_file.status_code, 413)
        self.assertEqual(too_big_file.json()['error'], 'app_file_too_large')

        CompanyQuota.objects.filter(company_id=10).update(app_max_file_bytes=1024, app_max_bucket_bytes=20)
        cap = self.client.put(
            '/storage/v1/apps/notes/files/me/cap.bin',
            data=b'y' * 24,
            content_type='application/octet-stream',
            **self.member,
        )
        self.assertEqual(cap.status_code, 413)
        self.assertEqual(cap.json()['error'], 'app_bucket_quota_exceeded')

        CompanyQuota.objects.filter(company_id=10).update(
            max_bytes=10,
            used_bytes=10,
            app_max_bucket_bytes=10 * 1024 * 1024,
            app_max_file_bytes=1024,
            app_max_keys_per_scope=100,
        )
        company_full = self._put_json('quota', {'z': 1})
        self.assertEqual(company_full.status_code, 413)
        self.assertEqual(company_full.json()['error'], 'company_quota_exceeded')

        CompanyQuota.objects.filter(company_id=10).update(max_bytes=10 * 1024 * 1024, max_bytes_per_user=8)
        UserQuota.objects.update_or_create(
            company_id=10, user_id=1, defaults={'max_bytes': 8, 'used_bytes': 0}
        )
        user_full = self._put_json('mine', {'hello': 'world'})
        self.assertEqual(user_full.status_code, 413)
        self.assertEqual(user_full.json()['error'], 'user_quota_exceeded')

        company_ok = self._put_json('shared', {'ok': True}, scope='company')
        self.assertEqual(company_ok.status_code, 201, company_ok.content)

    def test_file_upload_download_list_delete(self):
        created = self.client.put(
            '/storage/v1/apps/notes/files/me/docs/readme.txt',
            data=b'hello file',
            content_type='text/plain',
            **self.member,
        )
        self.assertEqual(created.status_code, 201, created.content)

        listed = self.client.get('/storage/v1/apps/notes/files/me?prefix=docs', **self.member)
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.json()[0]['path'], 'docs/readme.txt')

        downloaded = self.client.get('/storage/v1/apps/notes/files/me/docs/readme.txt', **self.member)
        self.assertEqual(downloaded.status_code, 200)
        self.assertEqual(b''.join(downloaded.streaming_content), b'hello file')

        traversal = self.client.put(
            '/storage/v1/apps/notes/files/me/../secret.txt',
            data=b'nope',
            content_type='text/plain',
            **self.member,
        )
        self.assertEqual(traversal.status_code, 400)

        deleted = self.client.delete('/storage/v1/apps/notes/files/me/docs/readme.txt', **self.member)
        self.assertEqual(deleted.status_code, 200)

        self.client.put(
            '/storage/v1/apps/notes/files/company/a.txt',
            data=b'a',
            content_type='text/plain',
            **self.member,
        )
        self.client.put(
            '/storage/v1/apps/notes/files/company/b.txt',
            data=b'b',
            content_type='text/plain',
            **self.member,
        )
        batch = self.client.post(
            '/storage/v1/apps/notes/files/company/delete',
            data={'paths': ['a.txt', 'b.txt']},
            format='json',
            **self.member,
        )
        self.assertEqual(batch.status_code, 200)
        self.assertEqual(sorted(batch.json()['deleted']), ['a.txt', 'b.txt'])

    def test_cross_company_app_and_user_isolation(self):
        self._put_json('secret', {'mine': True}, scope='me')
        self._put_json('shared', {'ok': True}, scope='company')

        other_me = self.client.get('/storage/v1/apps/notes/data/me/secret', **self.other)
        self.assertEqual(other_me.status_code, 404)

        other_company = self.client.get('/storage/v1/apps/notes/data/company/shared', **self.other)
        self.assertEqual(other_company.status_code, 200)

        foreign = self.client.get('/storage/v1/apps/notes/data/company/shared', **self.foreign)
        self.assertEqual(foreign.status_code, 404)

        other_app = self._put_json('secret', {'other': True}, app_id='calendar')
        self.assertEqual(other_app.status_code, 201)
        notes = self.client.get('/storage/v1/apps/notes/data/me/secret', **self.member)
        self.assertEqual(notes.json()['value'], {'mine': True})

        me_path = self.client.get('/storage/v1/apps/notes/data/users/1/secret', **self.member)
        self.assertEqual(me_path.status_code, 404)

    def test_clear_and_delete_bucket_permissions(self):
        self._put_json('mine', {'a': 1}, scope='me')
        self._put_json('shared', {'b': 2}, scope='company')
        self.client.put(
            '/storage/v1/apps/notes/data/me/theirs',
            data=b'{"c":3}',
            content_type='application/json',
            **self.other,
        )

        member_company = self.client.post(
            '/storage/v1/apps/notes/clear',
            data={'scope': 'company'},
            format='json',
            **self.member,
        )
        self.assertEqual(member_company.status_code, 403)
        self.assertEqual(member_company.json()['error'], 'forbidden')

        member_all = self.client.post(
            '/storage/v1/apps/notes/clear',
            data={'scope': 'all'},
            format='json',
            **self.member,
        )
        self.assertEqual(member_all.status_code, 403)

        member_delete = self.client.delete('/storage/v1/apps/notes/bucket', **self.member)
        self.assertEqual(member_delete.status_code, 403)

        mine = self.client.post(
            '/storage/v1/apps/notes/clear',
            data={'scope': 'me'},
            format='json',
            **self.member,
        )
        self.assertEqual(mine.status_code, 200)
        self.assertGreaterEqual(mine.json()['deleted'], 1)
        self.assertEqual(
            self.client.get('/storage/v1/apps/notes/data/me/mine', **self.member).status_code,
            404,
        )
        self.assertEqual(
            self.client.get('/storage/v1/apps/notes/data/company/shared', **self.member).status_code,
            200,
        )

        cleared = self.client.post(
            '/storage/v1/apps/notes/clear',
            data={'scope': 'all'},
            format='json',
            **self.owner,
        )
        self.assertEqual(cleared.status_code, 200)
        self.assertFalse(Bucket.objects.filter(company_id=10, app_id='notes').exists())

        self._put_json('again', {'d': 4})
        gone = self.client.delete('/storage/v1/apps/notes/bucket', **self.owner)
        self.assertEqual(gone.status_code, 200)
        self.assertFalse(StorageObject.objects.filter(company_id=10, bucket__kind=BucketKind.APP).exists())
        quota = CompanyQuota.objects.get(company_id=10)
        self.assertEqual(quota.used_bytes, 0)

    def test_generic_routes_webdav_mcp_shares_and_grants_hide_app_buckets(self):
        self._put_json('prefs', {'theme': 'dark'})
        bucket = Bucket.objects.get(company_id=10, app_id='notes')
        obj = StorageObject.objects.get(bucket=bucket)

        listed = self.client.get('/storage/v1/bucket', **self.member)
        names = {row['name'] for row in listed.json()}
        self.assertNotIn(bucket.name, names)
        self.assertIn('company', names)

        detail = self.client.get(f'/storage/v1/bucket/{bucket.name}', **self.member)
        self.assertEqual(detail.status_code, 404)

        generic = self.client.get(
            f'/storage/v1/object/{bucket.name}/{obj.name}',
            **self.member,
        )
        self.assertEqual(generic.status_code, 404)

        by_id = self.client.get(f'/storage/v1/object/id/{obj.id}', **self.member)
        self.assertEqual(by_id.status_code, 404)

        dav = self.client.generic('PROPFIND', '/dav/', **self.member, HTTP_DEPTH='1')
        self.assertEqual(dav.status_code, 207)
        self.assertNotIn(bucket.name.encode(), dav.content)

        dav_get = self.client.get(f'/dav/{bucket.name}/{obj.name}', **self.member)
        self.assertIn(dav_get.status_code, {403, 404})

        share = self.client.post(
            f'/storage/v1/share/{bucket.name}/{obj.name}',
            data={'expires_in': 60},
            format='json',
            **self.member,
        )
        self.assertEqual(share.status_code, 404)

        grant = self.client.post(
            '/storage/v1/access/grant',
            data={
                'bucket': bucket.name,
                'subject_type': 'user',
                'subject_id': '2',
                'resource_type': 'bucket',
                'permission': 'read',
            },
            format='json',
            **self.owner,
        )
        self.assertIn(grant.status_code, {400, 403, 404})
        self.assertNotEqual(grant.status_code, 201)

        from drf_spectacular.generators import SchemaGenerator

        schema = SchemaGenerator().get_schema(request=None, public=True)
        for path, path_item in schema['paths'].items():
            if '/apps' not in str(path):
                continue
            for operation in path_item.values():
                if isinstance(operation, dict):
                    self.assertNotIn('x-mcp', operation)

    def test_browse_usage_stats_and_quota_by_app(self):
        self._put_json('prefs', {'theme': 'dark'}, scope='company', app_name='Notes')
        self.client.put(
            '/storage/v1/apps/notes/files/me/photo.txt',
            data=b'pic',
            content_type='text/plain',
            **self.member,
        )
        self.client.put(
            '/storage/v1/apps/notes/files/me/other.txt',
            data=b'nope',
            content_type='text/plain',
            **self.other,
        )

        member_browse = self.client.get('/storage/v1/apps/notes/browse', **self.member)
        self.assertEqual(member_browse.status_code, 200)
        paths = {row['path'] for row in member_browse.json()['entries']}
        self.assertIn('company', paths)
        self.assertIn('users/1', paths)
        self.assertNotIn('users', paths)

        hidden = self.client.get('/storage/v1/apps/notes/browse/users/2/files/other.txt', **self.member)
        self.assertEqual(hidden.status_code, 403)

        owner_browse = self.client.get('/storage/v1/apps/notes/browse?prefix=users', **self.owner)
        self.assertEqual(owner_browse.status_code, 200)
        owner_paths = {row['path'] for row in owner_browse.json()['entries']}
        self.assertIn('users/1', owner_paths)
        self.assertIn('users/2', owner_paths)

        preview = self.client.get(
            '/storage/v1/apps/notes/browse/users/1/files/photo.txt',
            **self.member,
        )
        self.assertEqual(preview.status_code, 200)
        self.assertEqual(b''.join(preview.streaming_content), b'pic')

        usage = self.client.get('/storage/v1/apps/notes/usage', **self.member)
        self.assertEqual(usage.status_code, 200)
        self.assertGreater(usage.json()['total_bytes'], 0)
        self.assertIn('limit_bytes', usage.json())

        listed = self.client.get('/storage/v1/apps', **self.owner)
        self.assertEqual(listed.status_code, 200)
        row = listed.json()[0]
        self.assertEqual(row['app_id'], 'notes')
        self.assertIn('all_users_bytes', row)
        self.assertGreater(row['all_users_bytes'], 0)

        member_list = self.client.get('/storage/v1/apps', **self.member)
        member_row = member_list.json()[0]
        self.assertNotIn('all_users_bytes', member_row)
        self.assertEqual(member_row['total_bytes'], member_row['company_bytes'] + member_row['user_bytes'])
        self.assertLess(member_row['total_bytes'], row['total_bytes'])

        usage = self.client.get('/storage/v1/apps/notes/usage', **self.member)
        self.assertEqual(
            usage.json()['total_bytes'],
            usage.json()['user_bytes'] + usage.json()['company_bytes'],
        )

        stats = self.client.get('/storage/v1/stats', **self.member)
        self.assertEqual(stats.status_code, 200)
        self.assertTrue(any(item['app_id'] == 'notes' for item in stats.json()['by_app']))

        quota = self.client.get('/storage/v1/quota', **self.member)
        self.assertEqual(quota.status_code, 200)
        self.assertTrue(any(item['app_id'] == 'notes' for item in quota.json()['by_app']))

    @override_settings(STORAGE_APP_WRITE_RATE_LIMIT=2, STORAGE_APP_READ_RATE_LIMIT=2)
    def test_rate_limit(self):
        cache.clear()
        self.assertEqual(self._put_json('a', {'n': 1}).status_code, 201)
        self.assertEqual(self._put_json('b', {'n': 2}).status_code, 201)
        limited = self._put_json('c', {'n': 3})
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.json()['error'], 'rate_limited')

    def test_stats_hides_other_users_app_objects(self):
        self._put_json('secretkey', {'mine': True}, scope='me')
        self.client.put(
            '/storage/v1/apps/notes/data/me/theirkey',
            data=b'{"theirs":true}',
            content_type='application/json',
            **self.other,
        )
        member_stats = self.client.get('/storage/v1/stats', **self.member)
        self.assertEqual(member_stats.status_code, 200)
        body = member_stats.json()
        dumped = json.dumps(body)
        self.assertNotIn('theirkey', dumped)
        self.assertNotIn('users/2/', dumped)
        self.assertFalse(any(row.get('bucket', '').startswith('app-') for row in body['recent']))
        self.assertFalse(any(str(row.get('bucket__name', '')).startswith('app-') for row in body['by_bucket']))
        member_app = next(item for item in body['by_app'] if item['app_id'] == 'notes')
        self.assertNotIn('all_users_bytes', member_app)
        self.assertEqual(member_app['total_bytes'], member_app['company_bytes'] + member_app['user_bytes'])

        with patch('apps.authapi.agent_tokens.is_agent_principal', return_value=True):
            agent_stats = self.client.get('/storage/v1/stats', **self.member)
        self.assertEqual(agent_stats.status_code, 200)
        self.assertEqual(agent_stats.json()['by_app'], [])
        self.assertNotIn('theirkey', json.dumps(agent_stats.json()))

        built = build_storage_stats(company_id=10, user_id=1, include_all_users=False)
        self.assertFalse(any('users/2/' in (row.get('name') or '') for row in built['recent']))

    def test_deep_json_nan_and_infinity_are_invalid(self):
        nested = '[' * 800 + '0' + ']' * 800
        deep = self.client.put(
            '/storage/v1/apps/notes/data/me/deep',
            data=nested.encode(),
            content_type='application/json',
            **self.member,
        )
        self.assertEqual(deep.status_code, 400, deep.content)
        self.assertEqual(deep.json()['error'], 'invalid_json')

        objects = '{"n":' * 600 + '1' + '}' * 600
        deep_obj = self.client.put(
            '/storage/v1/apps/notes/data/me/deepobj',
            data=objects.encode(),
            content_type='application/json',
            **self.member,
        )
        self.assertEqual(deep_obj.status_code, 400)
        self.assertEqual(deep_obj.json()['error'], 'invalid_json')

        for raw in (b'NaN', b'Infinity', b'-Infinity', b'{"n": NaN}'):
            response = self.client.put(
                '/storage/v1/apps/notes/data/me/nan',
                data=raw,
                content_type='application/json',
                **self.member,
            )
            self.assertEqual(response.status_code, 400, raw)
            self.assertEqual(response.json()['error'], 'invalid_json')

    def test_if_match_accepts_etag_list(self):
        created = self._put_json('doc', {'n': 1})
        etag = created.json()['etag']
        parsed = parse_etag_list(f'"nope", W/"{etag}"')
        self.assertEqual(parsed[1], (True, etag))
        weak = self._put_json('doc', {'n': 2}, **{'If-Match': f'"deadbeef", "{etag}"'})
        self.assertEqual(weak.status_code, 200, weak.content)

    def test_file_named_delete_is_reachable(self):
        uploaded = self.client.put(
            '/storage/v1/apps/notes/files/me/delete',
            data=b'keep-me',
            content_type='text/plain',
            **self.member,
        )
        self.assertEqual(uploaded.status_code, 201, uploaded.content)
        downloaded = self.client.get('/storage/v1/apps/notes/files/me/delete', **self.member)
        self.assertEqual(downloaded.status_code, 200)
        self.assertEqual(b''.join(downloaded.streaming_content), b'keep-me')
        gone = self.client.delete('/storage/v1/apps/notes/files/me/delete', **self.member)
        self.assertEqual(gone.status_code, 200)

        self.client.put(
            '/storage/v1/apps/notes/files/company/a.txt',
            data=b'a',
            content_type='text/plain',
            **self.member,
        )
        batch = self.client.post(
            '/storage/v1/apps/notes/files/company/delete',
            data={'paths': ['a.txt']},
            format='json',
            **self.member,
        )
        self.assertEqual(batch.status_code, 200)
        self.assertEqual(batch.json()['deleted'], ['a.txt'])

    def test_app_writes_do_not_emit_storage_webhooks(self):
        ActionRule.objects.create(
            company_id=10,
            name='uploads',
            event_type='storage.object.uploaded',
            config={'url': 'https://example.com/hook'},
        )
        ActionRule.objects.create(
            company_id=10,
            name='deletes',
            event_type='storage.object.deleted',
            config={'url': 'https://example.com/hook'},
        )
        created = self._put_json('prefs', {'theme': 'dark'}, scope='me')
        self.assertEqual(created.status_code, 201)
        self.client.delete('/storage/v1/apps/notes/data/me/prefs', **self.member)
        self.assertFalse(ActionOutbox.objects.filter(company_id=10).exists())

        company_upload = self.client.post(
            '/storage/v1/object/company/hook.txt',
            data=b'hello',
            content_type='text/plain',
            **self.member,
        )
        self.assertEqual(company_upload.status_code, 200)
        self.assertTrue(ActionOutbox.objects.filter(company_id=10).exists())

    def test_concurrent_create_integrity_error_is_not_500(self):
        from django.db import IntegrityError

        with patch(
            'apps.storage.app_buckets.StorageObject.objects.create',
            side_effect=IntegrityError('duplicate'),
        ):
            conflict = self._put_json('race', {'n': 1}, **{'If-None-Match': '*'})
        self.assertEqual(conflict.status_code, 412)
        self.assertEqual(conflict.json()['error'], 'precondition_failed')

        with patch(
            'apps.storage.app_buckets.StorageObject.objects.create',
            side_effect=IntegrityError('duplicate'),
        ):
            exists = self.client.post(
                '/storage/v1/apps/notes/files/me/race.txt',
                data=b'abc',
                content_type='text/plain',
                **self.member,
            )
        self.assertEqual(exists.status_code, 400)
        self.assertEqual(exists.json()['error'], 'resource_already_exists')

    def _hide_existing_json_once(self, object_name):
        hidden = {'done': False}
        real_first = QuerySet.first

        def first(queryset):
            obj = real_first(queryset)
            if (
                not hidden['done']
                and isinstance(obj, StorageObject)
                and obj.name == object_name
            ):
                hidden['done'] = True
                return None
            return obj

        return patch.object(QuerySet, 'first', first)

    def test_unconditional_json_put_recovers_from_real_duplicate_insert(self):
        created = self._put_json('race', {'n': 1})
        self.assertEqual(created.status_code, 201, created.content)
        winner = StorageObject.objects.get(company_id=10, name='users/1/json/race.json')
        winner_key = winner.storage_key
        winner_size = winner.size

        with self.captureOnCommitCallbacks(execute=True):
            with self._hide_existing_json_once('users/1/json/race.json'):
                updated = self._put_json('race', {'n': 2, 'ok': True})
        self.assertEqual(updated.status_code, 200, updated.content)
        self.assertNotEqual(updated.status_code, 500)

        rows = list(StorageObject.objects.filter(company_id=10, name='users/1/json/race.json'))
        self.assertEqual(len(rows), 1)
        obj = rows[0]
        self.assertEqual(obj.size, updated.json()['size'])
        self.assertTrue(default_storage.exists(obj.storage_key))
        self.assertFalse(default_storage.exists(winner_key))
        fetched = self.client.get('/storage/v1/apps/notes/data/me/race', **self.member)
        self.assertEqual(fetched.status_code, 200)
        self.assertEqual(fetched.json()['value'], {'n': 2, 'ok': True})

        quota = CompanyQuota.objects.get(company_id=10)
        self.assertEqual(quota.used_bytes, obj.size)
        self.assertNotEqual(quota.used_bytes, winner_size + obj.size)

    def test_json_put_if_none_match_real_duplicate_insert_is_412(self):
        created = self._put_json('race', {'n': 1})
        self.assertEqual(created.status_code, 201, created.content)
        winner = StorageObject.objects.get(company_id=10, name='users/1/json/race.json')
        winner_key = winner.storage_key
        winner_etag = winner.etag
        quota_before = CompanyQuota.objects.get(company_id=10).used_bytes

        with self.captureOnCommitCallbacks(execute=True):
            with self._hide_existing_json_once('users/1/json/race.json'):
                conflict = self._put_json('race', {'n': 2}, **{'If-None-Match': '*'})
        self.assertEqual(conflict.status_code, 412, conflict.content)
        self.assertEqual(conflict.json()['error'], 'precondition_failed')

        obj = StorageObject.objects.get(company_id=10, name='users/1/json/race.json')
        self.assertEqual(obj.etag, winner_etag)
        self.assertEqual(obj.storage_key, winner_key)
        self.assertTrue(default_storage.exists(winner_key))
        self.assertEqual(CompanyQuota.objects.get(company_id=10).used_bytes, quota_before)

    def test_write_recreates_bucket_after_delete(self):
        self._put_json('prefs', {'theme': 'dark'})
        deleted = self.client.delete('/storage/v1/apps/notes/bucket', **self.owner)
        self.assertEqual(deleted.status_code, 200)
        again = self._put_json('prefs', {'theme': 'light'})
        self.assertEqual(again.status_code, 201, again.content)
        self.assertTrue(Bucket.objects.filter(company_id=10, app_id='notes').exists())
        self.assertTrue(
            StorageObject.objects.filter(company_id=10, name='users/1/json/prefs.json').exists()
        )

    def test_company_deletion_removes_app_buckets(self):
        self._put_json('prefs', {'theme': 'dark'})
        self.assertTrue(Bucket.objects.filter(company_id=10, kind=BucketKind.APP).exists())
        purge_company(10)
        self.assertFalse(Bucket.objects.filter(company_id=10).exists())
        self.assertFalse(StorageObject.objects.filter(company_id=10).exists())
