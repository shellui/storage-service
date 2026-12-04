"""Tests for storage-service."""

from __future__ import annotations

import io
from pathlib import Path
from unittest.mock import patch

import jwt
from django.core.files.storage import default_storage
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from datetime import timedelta

from django.utils import timezone

from apps.storage.access import COMPANY_BUCKET_NAME, ensure_company_bucket
from apps.storage.mime import guess_mime_type, mime_allowed, safe_object_path
from apps.storage.models import (
    Bucket,
    BucketKind,
    CompanyQuota,
    StorageObject,
    UserQuota,
    folder_placeholder_path,
)
from apps.storage.quotas import QuotaExceeded, assert_can_store
from apps.storage.services import upload_object


def make_token(
    *,
    user_id: int = 1,
    company_id: int = 10,
    email: str = 'user@example.com',
    is_staff: bool = False,
    is_company_owner: bool = False,
    secret: str = 'test-secret',
) -> str:
    payload = {
        'sub': str(user_id),
        'token_type': 'access',
        'user_id': user_id,
        'company_id': company_id,
        'email': email,
        'user_metadata': {
            'is_staff': is_staff,
            'is_company_owner': is_company_owner,
        },
        'exp': 2**31 - 1,
    }
    return jwt.encode(payload, secret, algorithm='HS256')


@override_settings(
    STORAGE_BACKEND='filesystem',
    JWT_HS256_FALLBACK_SECRET='test-secret',
    ALLOW_JWT_HS256_FALLBACK=True,
    IDENTITY_JWKS_URL='http://jwks.test/.well-known/jwks.json',
    DEFAULT_COMPANY_QUOTA_BYTES=1024 * 1024,
)
class MimeTests(TestCase):
    def test_guess_markdown(self):
        self.assertEqual(guess_mime_type('readme.md'), 'text/markdown')

    def test_mime_allowed_wildcard(self):
        self.assertTrue(mime_allowed('image/png', ['image/*']))
        self.assertFalse(mime_allowed('application/pdf', ['image/*']))

    def test_safe_path_rejects_traversal(self):
        with self.assertRaises(ValueError):
            safe_object_path('../secret')


class S3EndpointNormalizeTests(TestCase):
    def test_strips_path_and_bucket_subdomain(self):
        from config.s3utils import (
            infer_addressing_style,
            infer_s3_region,
            normalize_custom_domain,
            normalize_s3_endpoint,
        )

        endpoint = normalize_s3_endpoint(
            'https://shellui-storage.s3.eu-west-par.io.cloud.ovh.net/api/v3',
            'shellui-storage',
        )
        self.assertEqual(endpoint, 'https://s3.eu-west-par.io.cloud.ovh.net')
        self.assertEqual(infer_s3_region(endpoint, 'us-east-1'), 'eu-west-par')
        self.assertEqual(infer_addressing_style(endpoint, ''), 'virtual')
        self.assertIsNone(
            normalize_custom_domain(
                's3.eu-west-par.io.cloud.ovh.net',
                endpoint,
            )
        )

    def test_minio_stays_path_style(self):
        from config.s3utils import infer_addressing_style, normalize_s3_endpoint

        endpoint = normalize_s3_endpoint('http://minio:9000', 'shellui')
        self.assertEqual(endpoint, 'http://minio:9000')
        self.assertEqual(infer_addressing_style(endpoint, ''), 'path')


@override_settings(
    STORAGE_BACKEND='filesystem',
    JWT_HS256_FALLBACK_SECRET='test-secret',
    ALLOW_JWT_HS256_FALLBACK=True,
    IDENTITY_JWKS_URL='http://jwks.test/.well-known/jwks.json',
    DEFAULT_COMPANY_QUOTA_BYTES=1000,
    DEFAULT_USER_QUOTA_BYTES=0,
)
class QuotaTests(TestCase):
    def test_company_quota_blocks_overflow(self):
        assert_can_store(company_id=1, user_id=1, additional_bytes=500)
        CompanyQuota.objects.filter(company_id=1).update(used_bytes=800)
        with self.assertRaises(QuotaExceeded):
            assert_can_store(company_id=1, user_id=1, additional_bytes=300)

    def test_user_quota_override(self):
        CompanyQuota.objects.create(company_id=2, max_bytes=10_000, max_bytes_per_user=100)
        UserQuota.objects.create(company_id=2, user_id=5, max_bytes=50, used_bytes=40)
        with self.assertRaises(QuotaExceeded):
            assert_can_store(company_id=2, user_id=5, additional_bytes=20)


@override_settings(
    STORAGE_BACKEND='filesystem',
    JWT_HS256_FALLBACK_SECRET='test-secret',
    ALLOW_JWT_HS256_FALLBACK=True,
    IDENTITY_JWKS_URL='http://jwks.test/.well-known/jwks.json',
    DEFAULT_COMPANY_QUOTA_BYTES=10 * 1024 * 1024,
)
class StorageAPITests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.token = make_token()
        self.auth = {'HTTP_AUTHORIZATION': f'Bearer {self.token}'}
        self.jwks_patch = patch('apps.authapi.authentication.get_jwks_client')
        mock_client = self.jwks_patch.start()
        mock_client.return_value.get_signing_key.return_value = None
        self.addCleanup(self.jwks_patch.stop)

    def test_health_public(self):
        response = self.client.get('/storage/v1/health')
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body['status'], 'ok')
        self.assertIn('version', body)
        self.assertNotIn('storage_backend', body)
        self.assertNotIn('identity_jwks_source', body)
        self.assertNotIn('identity_jwks_url', body)

    def test_health_authenticated_includes_details(self):
        response = self.client.get('/storage/v1/health', **self.auth)
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body['status'], 'ok')
        self.assertIn('storage_backend', body)
        self.assertIn('identity_jwks_source', body)
        self.assertIn('identity_jwks_url', body)

    def test_uploads_do_not_write_into_dev_media_root(self):
        from django.conf import settings as django_settings

        from apps.storage.backends import is_s3_backend

        self.assertFalse(is_s3_backend())
        wrapped = getattr(default_storage, '_wrapped', default_storage)
        self.assertNotIn('s3', type(wrapped).__module__)

        response = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/isolated.txt',
            data=b'tmp',
            content_type='text/plain',
            **self.auth,
        )
        self.assertEqual(response.status_code, 200)
        obj = StorageObject.objects.get(name='isolated.txt')
        blob = (Path(default_storage.location) / obj.storage_key).resolve()
        self.assertTrue(blob.is_file())
        dev_media = (Path(django_settings.BASE_DIR) / 'data' / 'media').resolve()
        self.assertFalse(str(blob).startswith(str(dev_media)))
        self.assertTrue(str(blob).startswith(str(Path(django_settings.MEDIA_ROOT).resolve())))

    def test_upload_under_a_file_is_refused(self):
        created = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/plan.txt',
            data=b'plan',
            content_type='text/plain',
            **self.auth,
        )
        self.assertEqual(created.status_code, 200, created.content)
        nested = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/plan.txt/secret',
            data=b'no',
            content_type='text/plain',
            **self.auth,
        )
        self.assertEqual(nested.status_code, 409, nested.content)
        self.assertEqual(nested.json()['error'], 'invalid_destination')
        self.assertFalse(StorageObject.objects.filter(name='plan.txt/secret').exists())

    def test_list_buckets_provisions_company_only(self):
        response = self.client.get('/storage/v1/bucket', **self.auth)
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(len(body), 1)
        company = body[0]
        self.assertEqual(company['kind'], 'company')
        self.assertEqual(company['name'], COMPANY_BUCKET_NAME)
        self.assertEqual(company['access']['audience'], 'company')
        self.assertTrue(company['access']['shareable'])
        self.assertTrue(company['access']['grants_enabled'])
        self.assertFalse(company['public'])

    def test_create_bucket_disabled(self):
        response = self.client.post(
            '/storage/v1/bucket',
            {'name': 'custom', 'public': False},
            format='json',
            **self.auth,
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json().get('error'), 'bucket_create_disabled')

    def test_company_bucket_upload_list_download(self):
        content = b'hello nested world'
        response = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/folder/hello.txt',
            data=content,
            content_type='text/plain',
            **self.auth,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn('Key', response.json())

        listing = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': '', 'limit': 100},
            format='json',
            **self.auth,
        )
        self.assertEqual(listing.status_code, 200)
        names = [row['name'] for row in listing.json()]
        self.assertIn('folder', names)
        # Nested upload without ancestor grants → object is private to creator.
        nested = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': 'folder', 'limit': 100},
            format='json',
            **self.auth,
        )
        self.assertIn('hello.txt', [row['name'] for row in nested.json()])
        file_row = next(row for row in nested.json() if row['name'] == 'hello.txt')
        self.assertEqual(file_row['access']['audience'], 'restricted')
        self.assertIn('1', file_row['access'].get('allowed_user_ids') or [])

        download = self.client.get(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/folder/hello.txt',
            **self.auth,
        )
        self.assertEqual(download.status_code, 200)
        self.assertEqual(b''.join(download.streaming_content), content)

        other_auth = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=2)}'}
        denied = self.client.get(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/folder/hello.txt',
            **other_auth,
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json().get('error'), 'path_access_denied')

    def test_upload_private_by_default(self):
        upload = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/solo.txt',
            data=b'mine',
            content_type='text/plain',
            **self.auth,
        )
        self.assertEqual(upload.status_code, 200)

        listing = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': '', 'limit': 100},
            format='json',
            **self.auth,
        )
        row = next(r for r in listing.json() if r['name'] == 'solo.txt')
        self.assertEqual(row['access']['audience'], 'restricted')

        other_auth = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=2)}'}
        denied = self.client.get(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/solo.txt',
            **other_auth,
        )
        self.assertEqual(denied.status_code, 403)

        other_list = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': '', 'limit': 100},
            format='json',
            **other_auth,
        )
        self.assertEqual(other_list.status_code, 200)
        self.assertNotIn('solo.txt', [r['name'] for r in other_list.json()])

    def test_delete_file_removes_object_grants(self):
        from apps.storage.models import StorageAccessGrant

        upload = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/gone.txt',
            data=b'bye',
            content_type='text/plain',
            **self.auth,
        )
        self.assertEqual(upload.status_code, 200)
        obj = StorageObject.objects.get(name='gone.txt')
        self.assertGreater(
            StorageAccessGrant.objects.filter(
                resource_type='object',
                object=obj,
            ).count(),
            0,
        )

        deleted = self.client.delete(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/gone.txt',
            **self.auth,
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertFalse(
            StorageAccessGrant.objects.filter(
                resource_type='object',
                object_id=obj.id,
            ).exists()
        )

    def test_delete_file_keeps_parent_folder_grants(self):
        from apps.storage.models import StorageAccessGrant

        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/keep-folder/.emptyFolderPlaceholder',
            data=b'',
            content_type='application/octet-stream',
            **self.auth,
        )
        nested = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/keep-folder/note.txt',
            data=b'n',
            content_type='text/plain',
            **self.auth,
        )
        self.assertEqual(nested.status_code, 200)
        folder_grants = StorageAccessGrant.objects.filter(
            resource_type='folder',
            object__name=folder_placeholder_path('keep-folder'),
        )
        self.assertGreater(folder_grants.count(), 0)

        deleted = self.client.delete(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/keep-folder/note.txt',
            **self.auth,
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertTrue(
            StorageAccessGrant.objects.filter(
                resource_type='folder',
                object__name=folder_placeholder_path('keep-folder'),
            ).exists()
        )

    def test_delete_folder_prefix_removes_folder_grants(self):
        from apps.storage.models import StorageAccessGrant

        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/drop-me/.emptyFolderPlaceholder',
            data=b'',
            content_type='application/octet-stream',
            **self.auth,
        )
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/drop-me/a.txt',
            data=b'a',
            content_type='text/plain',
            **self.auth,
        )
        self.assertTrue(
            StorageAccessGrant.objects.filter(
                resource_type='folder',
                object__name=folder_placeholder_path('drop-me'),
            ).exists()
        )

        deleted = self.client.delete(
            f'/storage/v1/object/prefix/{COMPANY_BUCKET_NAME}',
            {'prefix': 'drop-me'},
            format='json',
            **self.auth,
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertFalse(
            StorageAccessGrant.objects.filter(
                resource_type='folder',
                object__name=folder_placeholder_path('drop-me'),
            ).exists()
        )
        self.assertFalse(
            StorageAccessGrant.objects.filter(object__name__startswith='drop-me/').exists()
        )

    def test_empty_folder_placeholder_is_private(self):
        upload = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/projects/.emptyFolderPlaceholder',
            data=b'',
            content_type='application/octet-stream',
            **self.auth,
        )
        self.assertEqual(upload.status_code, 200)

        listing = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': '', 'limit': 100},
            format='json',
            **self.auth,
        )
        folder_row = next(r for r in listing.json() if r['name'] == 'projects')
        self.assertEqual(folder_row['access']['audience'], 'restricted')
        self.assertIn('1', folder_row['access'].get('allowed_user_ids') or [])
        self.assertIsNone(folder_row['id'])
        self.assertEqual(folder_row['folder_id'], upload.json()['Id'])

    def test_resolve_folder_id_survives_rename(self):
        created = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/projects/.emptyFolderPlaceholder',
            data=b'',
            content_type='application/octet-stream',
            **self.auth,
        )
        self.assertEqual(created.status_code, 200)
        folder_id = created.json()['Id']

        renamed = self.client.post(
            f'/storage/v1/object/prefix/{COMPANY_BUCKET_NAME}',
            {'from': 'projects', 'to': 'renamed-projects'},
            format='json',
            **self.auth,
        )
        self.assertEqual(renamed.status_code, 200)

        resolved = self.client.get(
            f'/storage/v1/object/id/{folder_id}',
            **self.auth,
        )
        self.assertEqual(resolved.status_code, 200)
        body = resolved.json()
        self.assertEqual(body['id'], folder_id)
        self.assertEqual(body['type'], 'folder')
        self.assertEqual(body['path'], 'renamed-projects')
        self.assertEqual(body['name'], 'renamed-projects')
        self.assertEqual(body['bucket'], COMPANY_BUCKET_NAME)

    def test_nested_inherits_folder_grants(self):
        # Create private folder via placeholder, then upload nested file — inherits.
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/vault/.emptyFolderPlaceholder',
            data=b'',
            content_type='application/octet-stream',
            **self.auth,
        )
        nested = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/vault/secret.txt',
            data=b'secret',
            content_type='text/plain',
            **self.auth,
        )
        self.assertEqual(nested.status_code, 200)

        listing = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': 'vault', 'limit': 100},
            format='json',
            **self.auth,
        )
        file_row = next(r for r in listing.json() if r['name'] == 'secret.txt')
        self.assertEqual(file_row['access']['audience'], 'restricted')

        # No object-level grants — inheritance from folder only.
        from apps.storage.models import StorageAccessGrant

        object_grants = StorageAccessGrant.objects.filter(
            resource_type='object',
            object__name='vault/secret.txt',
        )
        self.assertEqual(object_grants.count(), 0)
        folder_grants = StorageAccessGrant.objects.filter(
            resource_type='folder',
            object__name=folder_placeholder_path('vault'),
        )
        self.assertEqual(folder_grants.count(), 2)

        other_auth = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=2)}'}
        denied = self.client.get(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/vault/secret.txt',
            **other_auth,
        )
        self.assertEqual(denied.status_code, 403)

        # Manual grant lets another user in.
        allow = self.client.post(
            '/storage/v1/access/grant',
            {
                'bucket': COMPANY_BUCKET_NAME,
                'subject_type': 'user',
                'subject_id': '2',
                'resource_type': 'folder',
                'resource_id': 'vault',
                'permission': 'read',
                'effect': 'allow',
            },
            format='json',
            **self.auth,
        )
        self.assertEqual(allow.status_code, 201)
        allowed = self.client.get(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/vault/secret.txt',
            **other_auth,
        )
        self.assertEqual(allowed.status_code, 200)

    def test_nested_folder_copies_parent_grants(self):
        """Nested folder materializes parent ACL (not company-open with empty grants)."""
        from apps.storage.models import StorageAccessGrant

        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/vault/.emptyFolderPlaceholder',
            data=b'',
            content_type='application/octet-stream',
            **self.auth,
        )
        # Share parent with user 2 before creating nested folder.
        self.client.post(
            '/storage/v1/access/grant',
            {
                'bucket': COMPANY_BUCKET_NAME,
                'subject_type': 'user',
                'subject_id': '2',
                'resource_type': 'folder',
                'resource_id': 'vault',
                'permission': 'read',
                'effect': 'allow',
            },
            format='json',
            **self.auth,
        )

        nested = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/vault/team/.emptyFolderPlaceholder',
            data=b'',
            content_type='application/octet-stream',
            **self.auth,
        )
        self.assertEqual(nested.status_code, 200)

        team_grants = list(
            StorageAccessGrant.objects.filter(
                resource_type='folder',
                object__name=folder_placeholder_path('vault/team'),
            )
        )
        # deny company + allow user 1 + allow user 2 (copied from parent)
        self.assertEqual(len(team_grants), 3)
        subjects = {(g.effect, g.subject_type, g.subject_id) for g in team_grants}
        self.assertIn(('deny', 'company', '10'), subjects)
        self.assertIn(('allow', 'user', '1'), subjects)
        self.assertIn(('allow', 'user', '2'), subjects)

        listing = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': 'vault', 'limit': 100},
            format='json',
            **self.auth,
        )
        team_row = next(r for r in listing.json() if r['name'] == 'team')
        self.assertEqual(team_row['access']['audience'], 'restricted')
        self.assertEqual(set(team_row['access'].get('allowed_user_ids') or []), {'1', '2'})

        other_auth = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=2)}'}
        # User 2 can list/see under vault/team (read via copied grant).
        other_list = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': 'vault/team', 'limit': 100},
            format='json',
            **other_auth,
        )
        self.assertEqual(other_list.status_code, 200)

        stranger = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=3)}'}
        stranger_list = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': 'vault', 'limit': 100},
            format='json',
            **stranger,
        )
        self.assertNotIn('team', [r['name'] for r in stranger_list.json()])

    def test_cannot_make_nested_folder_public_while_parent_private(self):
        """Removing company deny under a private parent must fail with a clear error."""
        from apps.storage.models import StorageAccessGrant

        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/vault/.emptyFolderPlaceholder',
            data=b'',
            content_type='application/octet-stream',
            **self.auth,
        )
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/vault/team/.emptyFolderPlaceholder',
            data=b'',
            content_type='application/octet-stream',
            **self.auth,
        )

        deny = StorageAccessGrant.objects.get(
            resource_type='folder',
            object__name=folder_placeholder_path('vault/team'),
            effect='deny',
            subject_type='company',
        )
        resp = self.client.delete(
            f'/storage/v1/access/grant/{deny.id}',
            **self.auth,
        )
        self.assertEqual(resp.status_code, 400)
        body = resp.json()
        self.assertEqual(body.get('error'), 'parent_folder_private')
        self.assertIn('vault', body.get('message', ''))
        self.assertIn('private', body.get('message', '').lower())

        # Company allow on nested path is also blocked (would pierce parent).
        allow_company = self.client.post(
            '/storage/v1/access/grant',
            {
                'bucket': COMPANY_BUCKET_NAME,
                'subject_type': 'company',
                'subject_id': '10',
                'resource_type': 'folder',
                'resource_id': 'vault/team',
                'permission': 'read',
                'effect': 'allow',
            },
            format='json',
            **self.auth,
        )
        self.assertEqual(allow_company.status_code, 400)
        self.assertEqual(allow_company.json().get('error'), 'parent_folder_private')

        # Opening the parent first, then the nested folder, works.
        for g in StorageAccessGrant.objects.filter(
            resource_type='folder',
            object__name=folder_placeholder_path('vault'),
        ):
            self.client.delete(f'/storage/v1/access/grant/{g.id}', **self.auth)
        # Parent no longer private — nested make-public should succeed.
        resp2 = self.client.delete(
            f'/storage/v1/access/grant/{deny.id}',
            **self.auth,
        )
        self.assertEqual(resp2.status_code, 204)

    def test_cannot_make_nested_file_public_while_parent_private(self):
        """Same rule for files: cannot remove object company-deny under a private folder."""
        from apps.storage.models import StorageAccessGrant

        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/vault/.emptyFolderPlaceholder',
            data=b'',
            content_type='application/octet-stream',
            **self.auth,
        )
        # File with its own private grants (e.g. made private locally).
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/vault/note.txt',
            data=b'note',
            content_type='text/plain',
            **self.auth,
        )
        # Nested upload inherits — add object-level private grants explicitly
        # (allow first so the creator is not locked out by the company deny).
        allow_self = self.client.post(
            '/storage/v1/access/grant',
            {
                'bucket': COMPANY_BUCKET_NAME,
                'subject_type': 'user',
                'subject_id': '1',
                'resource_type': 'object',
                'resource_id': 'vault/note.txt',
                'permission': 'admin',
                'effect': 'allow',
            },
            format='json',
            **self.auth,
        )
        self.assertEqual(allow_self.status_code, 201)
        deny = self.client.post(
            '/storage/v1/access/grant',
            {
                'bucket': COMPANY_BUCKET_NAME,
                'subject_type': 'company',
                'subject_id': '10',
                'resource_type': 'object',
                'resource_id': 'vault/note.txt',
                'permission': 'read',
                'effect': 'deny',
            },
            format='json',
            **self.auth,
        )
        self.assertEqual(deny.status_code, 201)

        effective = self.client.get(
            '/storage/v1/access/grant',
            {
                'bucket': COMPANY_BUCKET_NAME,
                'resource_type': 'object',
                'resource_id': 'vault/note.txt',
                'include_effective': '1',
            },
            **self.auth,
        )
        self.assertEqual(effective.status_code, 200)
        body = effective.json()
        self.assertEqual(body.get('private_ancestor'), 'vault')
        self.assertTrue(any(g['effect'] == 'deny' for g in body.get('grants') or []))

        grant_id = deny.json()['id']
        resp = self.client.delete(
            f'/storage/v1/access/grant/{grant_id}',
            **self.auth,
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json().get('error'), 'parent_folder_private')
        self.assertIn('vault', resp.json().get('message', ''))

        # Company allow on the file is also blocked.
        allow = self.client.post(
            '/storage/v1/access/grant',
            {
                'bucket': COMPANY_BUCKET_NAME,
                'subject_type': 'company',
                'subject_id': '10',
                'resource_type': 'object',
                'resource_id': 'vault/note.txt',
                'permission': 'read',
                'effect': 'allow',
            },
            format='json',
            **self.auth,
        )
        self.assertEqual(allow.status_code, 400)
        self.assertEqual(allow.json().get('error'), 'parent_folder_private')

    def test_public_download_disabled(self):
        ensure_company_bucket(company_id=10)
        bucket = Bucket.objects.get(company_id=10, name=COMPANY_BUCKET_NAME)
        upload_object(
            bucket=bucket,
            path='logo.png',
            fileobj=io.BytesIO(b'png'),
            owner_id=1,
            content_type='image/png',
        )
        response = self.client.get(f'/storage/v1/object/public/{COMPANY_BUCKET_NAME}/logo.png')
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json().get('error'), 'public_download_disabled')

    def test_missing_token_rejected(self):
        list_resp = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': '', 'limit': 10},
            format='json',
        )
        self.assertIn(list_resp.status_code, {401, 403})

    def _expired_auth(self):
        expired = jwt.encode(
            {
                'sub': '1',
                'token_type': 'access',
                'user_id': 1,
                'company_id': 10,
                'email': 'user@example.com',
                'user_metadata': {'is_staff': False, 'is_company_owner': False},
                'exp': 1,
            },
            'test-secret',
            algorithm='HS256',
        )
        return {'HTTP_AUTHORIZATION': f'Bearer {expired}'}

    def test_expired_token_rejected_on_object_list(self):
        """Expired JWT must not list private company objects (data leak)."""
        auth = self._expired_auth()
        list_resp = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': '', 'limit': 10},
            format='json',
            **auth,
        )
        self.assertEqual(list_resp.status_code, 401)
        self.assertIn('expired', list_resp.json().get('detail', '').lower())

    def test_expired_token_rejected_on_bucket_list(self):
        """Expired JWT must not list buckets."""
        response = self.client.get('/storage/v1/bucket', **self._expired_auth())
        self.assertEqual(response.status_code, 401)
        self.assertIn('expired', response.json().get('detail', '').lower())

    def test_expired_token_rejected_on_object_download(self):
        """Expired JWT must not download or preview object bytes."""
        # Seed an object with a valid token first.
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/secret.txt',
            data=b'top-secret',
            content_type='text/plain',
            **self.auth,
        )
        response = self.client.get(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/secret.txt',
            **self._expired_auth(),
        )
        self.assertEqual(response.status_code, 401)
        body = response.json()
        self.assertIn('expired', body.get('detail', '').lower())
        # Response must not contain file bytes
        self.assertNotIn(b'top-secret', response.content)

    def test_expired_token_rejected_on_authenticated_download_alias(self):
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/secret2.txt',
            data=b'top-secret-2',
            content_type='text/plain',
            **self.auth,
        )
        response = self.client.get(
            f'/storage/v1/object/authenticated/{COMPANY_BUCKET_NAME}/secret2.txt',
            **self._expired_auth(),
        )
        self.assertEqual(response.status_code, 401)
        self.assertIn('expired', response.json().get('detail', '').lower())
        self.assertNotIn(b'top-secret-2', response.content)

    def test_stats_endpoint(self):
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/note.md',
            data=b'# hi',
            content_type='text/markdown',
            **self.auth,
        )
        response = self.client.get('/storage/v1/stats', **self.auth)
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertGreaterEqual(body['object_count'], 1)

    def test_folder_prefix_stats_and_delete(self):
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/reports/q1.txt',
            data=b'q1',
            content_type='text/plain',
            **self.auth,
        )
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/reports/nested/q2.txt',
            data=b'q2',
            content_type='text/plain',
            **self.auth,
        )
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/keep.txt',
            data=b'keep',
            content_type='text/plain',
            **self.auth,
        )

        stats = self.client.get(
            f'/storage/v1/object/prefix/{COMPANY_BUCKET_NAME}?prefix=reports',
            **self.auth,
        )
        self.assertEqual(stats.status_code, 200)
        self.assertEqual(stats.json()['file_count'], 2)

        deleted = self.client.delete(
            f'/storage/v1/object/prefix/{COMPANY_BUCKET_NAME}',
            {'prefix': 'reports'},
            format='json',
            **self.auth,
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(deleted.json()['count'], 2)

        listing = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': '', 'limit': 100},
            format='json',
            **self.auth,
        )
        names = [row['name'] for row in listing.json()]
        self.assertIn('keep.txt', names)
        self.assertNotIn('reports', names)

    def test_bulk_delete_enforces_path_acl(self):
        """Bulk delete must check write ACL per path (fail closed on deny)."""
        for name in ('owned/a.txt', 'owned/b.txt'):
            resp = self.client.post(
                f'/storage/v1/object/{COMPANY_BUCKET_NAME}/{name}',
                data=b'x',
                content_type='text/plain',
                **self.auth,
            )
            self.assertEqual(resp.status_code, 200)

        other_auth = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=2)}'}
        denied = self.client.delete(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}',
            ['owned/a.txt', 'owned/b.txt'],
            format='json',
            **other_auth,
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json().get('error'), 'path_access_denied')
        self.assertTrue(
            StorageObject.objects.filter(name__startswith='owned/').exists()
        )

        deleted = self.client.delete(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}',
            ['owned/a.txt', 'owned/b.txt'],
            format='json',
            **self.auth,
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(len(deleted.json()), 2)
        self.assertFalse(StorageObject.objects.filter(name__startswith='owned/').exists())

    def test_prefix_delete_enforces_path_acl(self):
        """Prefix delete must check write ACL on every object under the prefix."""
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/private/q1.txt',
            data=b'q1',
            content_type='text/plain',
            **self.auth,
        )
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/private/nested/q2.txt',
            data=b'q2',
            content_type='text/plain',
            **self.auth,
        )

        other_auth = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=2)}'}
        denied = self.client.delete(
            f'/storage/v1/object/prefix/{COMPANY_BUCKET_NAME}',
            {'prefix': 'private'},
            format='json',
            **other_auth,
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json().get('error'), 'path_access_denied')
        self.assertEqual(
            StorageObject.objects.filter(name__startswith='private/').count(),
            2,
        )

        deleted = self.client.delete(
            f'/storage/v1/object/prefix/{COMPANY_BUCKET_NAME}',
            {'prefix': 'private'},
            format='json',
            **self.auth,
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(deleted.json()['count'], 2)
        self.assertFalse(
            StorageObject.objects.filter(name__startswith='private/').exists()
        )

    def test_prefix_rename_checks_write_on_every_object(self):
        """A member cannot rename a prefix that holds another member's private file."""
        from apps.storage.models import StorageAccessGrant

        uploaded = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/notes/secret.pdf',
            data=b'secret',
            content_type='application/pdf',
            **self.auth,
        )
        self.assertEqual(uploaded.status_code, 200)
        self.assertFalse(
            StorageAccessGrant.objects.filter(
                resource_type='folder',
                object__name__startswith='notes/',
            ).exists()
        )

        member_b = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=2)}'}
        denied = self.client.post(
            f'/storage/v1/object/prefix/{COMPANY_BUCKET_NAME}',
            {'from': 'notes', 'to': 'moved/notes'},
            format='json',
            **member_b,
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json().get('error'), 'path_access_denied')
        self.assertTrue(StorageObject.objects.filter(name='notes/secret.pdf').exists())
        self.assertFalse(StorageObject.objects.filter(name='moved/notes/secret.pdf').exists())

        still_there = self.client.delete(
            f'/storage/v1/object/prefix/{COMPANY_BUCKET_NAME}',
            {'prefix': 'notes'},
            format='json',
            **member_b,
        )
        self.assertEqual(still_there.status_code, 403)
        self.assertEqual(still_there.json().get('error'), 'path_access_denied')
        self.assertTrue(StorageObject.objects.filter(name='notes/secret.pdf').exists())

        renamed = self.client.post(
            f'/storage/v1/object/prefix/{COMPANY_BUCKET_NAME}',
            {'from': 'notes', 'to': 'moved/notes'},
            format='json',
            **self.auth,
        )
        self.assertEqual(renamed.status_code, 200)
        self.assertFalse(StorageObject.objects.filter(name='notes/secret.pdf').exists())
        self.assertTrue(StorageObject.objects.filter(name='moved/notes/secret.pdf').exists())

    def test_group_subject_grant_is_rejected(self):
        uploaded = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/notes/secret.pdf',
            data=b'secret',
            content_type='application/pdf',
            **self.auth,
        )
        self.assertEqual(uploaded.status_code, 200)
        from apps.storage.models import StorageAccessGrant

        response = self.client.post(
            '/storage/v1/access/grant',
            {
                'bucket': COMPANY_BUCKET_NAME,
                'subject_type': 'group',
                'subject_id': '42',
                'resource_type': 'object',
                'resource_id': 'notes/secret.pdf',
                'permission': 'read',
                'effect': 'deny',
            },
            format='json',
            **self.auth,
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json().get('error'), 'group_grants_unsupported')
        self.assertFalse(StorageAccessGrant.objects.filter(subject_type='group').exists())

    def test_bucket_empty_enforces_path_acl(self):
        """Empty bucket must fail closed when any object is not writable."""
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/user1-only.txt',
            data=b'mine',
            content_type='text/plain',
            **self.auth,
        )
        other_auth = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=2)}'}
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/user2-only.txt',
            data=b'theirs',
            content_type='text/plain',
            **other_auth,
        )

        denied = self.client.post(
            f'/storage/v1/bucket/{COMPANY_BUCKET_NAME}/empty',
            **other_auth,
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json().get('error'), 'path_access_denied')
        self.assertEqual(StorageObject.objects.count(), 2)

        denied_owner = self.client.post(
            f'/storage/v1/bucket/{COMPANY_BUCKET_NAME}/empty',
            **self.auth,
        )
        self.assertEqual(denied_owner.status_code, 403)
        self.assertEqual(denied_owner.json().get('error'), 'path_access_denied')
        self.assertEqual(StorageObject.objects.count(), 2)

        self.client.delete(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/user2-only.txt',
            **other_auth,
        )
        emptied = self.client.post(
            f'/storage/v1/bucket/{COMPANY_BUCKET_NAME}/empty',
            **self.auth,
        )
        self.assertEqual(emptied.status_code, 200)
        self.assertFalse(StorageObject.objects.exists())

    def test_bulk_delete_allows_grantee_write_access(self):
        """Grantees with write access may bulk-delete shared private paths."""
        upload = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/shared.txt',
            data=b'secret',
            content_type='text/plain',
            **self.auth,
        )
        self.assertEqual(upload.status_code, 200)

        other_auth = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=2)}'}
        grant = self.client.post(
            '/storage/v1/access/grant',
            {
                'bucket': COMPANY_BUCKET_NAME,
                'subject_type': 'user',
                'subject_id': '2',
                'resource_type': 'object',
                'resource_id': 'shared.txt',
                'permission': 'write',
                'effect': 'allow',
            },
            format='json',
            **self.auth,
        )
        self.assertEqual(grant.status_code, 201)

        deleted = self.client.delete(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}',
            ['shared.txt'],
            format='json',
            **other_auth,
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertFalse(
            StorageObject.objects.filter(name='shared.txt').exists()
        )

    def test_prefix_stats_respects_path_acl(self):
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/reports/q1.txt',
            data=b'q1',
            content_type='text/plain',
            **self.auth,
        )
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/reports/nested/q2.txt',
            data=b'q2',
            content_type='text/plain',
            **self.auth,
        )

        owner_stats = self.client.get(
            f'/storage/v1/object/prefix/{COMPANY_BUCKET_NAME}?prefix=reports',
            **self.auth,
        )
        self.assertEqual(owner_stats.status_code, 200)
        self.assertEqual(owner_stats.json()['file_count'], 2)

        other_auth = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=2)}'}
        other_stats = self.client.get(
            f'/storage/v1/object/prefix/{COMPANY_BUCKET_NAME}?prefix=reports',
            **other_auth,
        )
        self.assertEqual(other_stats.status_code, 200)
        self.assertEqual(other_stats.json()['file_count'], 0)
        self.assertEqual(other_stats.json()['object_count'], 0)
        self.assertEqual(other_stats.json()['total_bytes'], 0)

    @override_settings(SIGNED_URL_EXPIRES=3600, STORAGE_BACKEND='s3')
    def test_signed_url_ttl_capped(self):
        from unittest.mock import MagicMock

        from apps.storage.downloads import build_signed_url

        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/signed.txt',
            data=b'signed',
            content_type='text/plain',
            **self.auth,
        )
        obj = StorageObject.objects.get(name='signed.txt')

        with override_settings(STORAGE_BACKEND='s3'), patch('apps.storage.downloads.default_storage') as mock_storage:
            mock_storage._normalize_name = lambda key: key
            client = mock_storage.connection.meta.client
            client.generate_presigned_url = MagicMock(return_value='https://signed.example/object')
            build_signed_url(obj, expires_in=999_999)
            self.assertEqual(client.generate_presigned_url.call_args.kwargs['ExpiresIn'], 3600)

        with override_settings(STORAGE_BACKEND='s3'), patch('apps.storage.downloads.default_storage') as mock_storage:
            mock_storage._normalize_name = lambda key: key
            client = mock_storage.connection.meta.client
            client.generate_presigned_url = MagicMock(return_value='https://signed.example/object')
            response = self.client.post(
                f'/storage/v1/object/sign/{COMPANY_BUCKET_NAME}/signed.txt',
                {'expiresIn': 999_999},
                format='json',
                **self.auth,
            )
            self.assertEqual(response.status_code, 200)
            self.assertIn('signedURL', response.json())
            self.assertEqual(client.generate_presigned_url.call_args.kwargs['ExpiresIn'], 3600)

    def test_folder_rename_moves_objects_and_grants(self):
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/reports/q1.txt',
            data=b'q1',
            content_type='text/plain',
            **self.auth,
        )
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/reports/nested/q2.txt',
            data=b'q2',
            content_type='text/plain',
            **self.auth,
        )
        owner_auth = {
            'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=1, is_company_owner=True)}'
        }
        deny = self.client.post(
            '/storage/v1/access/grant',
            {
                'bucket': COMPANY_BUCKET_NAME,
                'subject_type': 'company',
                'subject_id': '10',
                'resource_type': 'folder',
                'resource_id': 'reports',
                'permission': 'read',
                'effect': 'deny',
            },
            format='json',
            **owner_auth,
        )
        self.assertEqual(deny.status_code, 201)
        deny_id = deny.json()['id']
        allow = self.client.post(
            '/storage/v1/access/grant',
            {
                'bucket': COMPANY_BUCKET_NAME,
                'subject_type': 'user',
                'subject_id': '1',
                'resource_type': 'folder',
                'resource_id': 'reports',
                'permission': 'write',
                'effect': 'allow',
            },
            format='json',
            **owner_auth,
        )
        self.assertEqual(allow.status_code, 201)
        allow_id = allow.json()['id']

        renamed = self.client.post(
            f'/storage/v1/object/prefix/{COMPANY_BUCKET_NAME}',
            {'from': 'reports', 'to': 'archives'},
            format='json',
            **self.auth,
        )
        self.assertEqual(renamed.status_code, 200)
        body = renamed.json()
        self.assertEqual(body['from'], 'reports')
        self.assertEqual(body['to'], 'archives')
        # q1.txt, nested/q2.txt, plus the folder marker created for the grant.
        self.assertEqual(body['moved'], 3)
        # Includes auto-private grants on the folder tree, plus our deny/allow.
        self.assertGreaterEqual(body['grants_updated'], 2)

        listing = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': '', 'limit': 100},
            format='json',
            **self.auth,
        )
        names = [row['name'] for row in listing.json()]
        self.assertIn('archives', names)
        self.assertNotIn('reports', names)

        nested = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': 'archives', 'limit': 100},
            format='json',
            **self.auth,
        )
        nested_names = [row['name'] for row in nested.json()]
        self.assertIn('q1.txt', nested_names)
        self.assertIn('nested', nested_names)

        grants = self.client.get(
            '/storage/v1/access/grant',
            {'resource_type': 'folder', 'resource_id': 'archives', 'bucket': COMPANY_BUCKET_NAME},
            **owner_auth,
        )
        self.assertEqual(grants.status_code, 200)
        by_id = {g['id']: g for g in grants.json()}
        self.assertEqual(by_id[deny_id]['resource_id'], 'archives')
        self.assertEqual(by_id[allow_id]['resource_id'], 'archives')

    def test_delete_prunes_empty_filesystem_dirs(self):
        response = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/nested/file.txt',
            data=b'bye',
            content_type='text/plain',
            **self.auth,
        )
        self.assertEqual(response.status_code, 200)
        obj = StorageObject.objects.get(bucket__name=COMPANY_BUCKET_NAME, name='nested/file.txt')
        storage_key = obj.storage_key
        root = Path(default_storage.location)
        object_dir = (root / storage_key).parent
        self.assertTrue(object_dir.is_dir())

        deleted = self.client.delete(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/nested/file.txt',
            **self.auth,
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertFalse((object_dir / 'file.txt').exists())
        self.assertFalse(object_dir.exists())

    def test_quota_endpoint(self):
        response = self.client.get('/storage/v1/quota', **self.auth)
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body['company_id'], 10)

    def test_markdown_signal_stores_sidecar(self):
        md = b'# Title\n\nHello **world**.\n'
        response = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/readme.md',
            data=md,
            content_type='text/markdown',
            **self.auth,
        )
        self.assertEqual(response.status_code, 200)
        obj = StorageObject.objects.get(name='readme.md')
        self.assertIn('markdown_text', obj.metadata)
        self.assertIn('Title', obj.metadata['markdown_text'])

    def test_webdav_propfind_and_put(self):
        ensure_company_bucket(company_id=10)
        response = self.client.generic('PROPFIND', '/dav/', **self.auth, HTTP_DEPTH='1')
        self.assertEqual(response.status_code, 207)
        self.assertIn(COMPANY_BUCKET_NAME.encode(), response.content)

        response = self.client.put(
            f'/dav/{COMPANY_BUCKET_NAME}/notes/hello.md',
            data=b'# hi\n',
            content_type='text/markdown',
            **self.auth,
        )
        self.assertIn(response.status_code, (201, 204))
        self.assertTrue(
            StorageObject.objects.filter(
                bucket__name=COMPANY_BUCKET_NAME,
                name='notes/hello.md',
            ).exists()
        )

    def test_webdav_href_encodes_spaces(self):
        """PROPFIND hrefs must percent-encode spaces so clients keep the entry."""
        ensure_company_bucket(company_id=10)
        # Make company-open so grants don't obscure the encoding check.
        from apps.storage.models import StorageAccessGrant

        upload = self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/My Report.pdf',
            data=b'%PDF',
            content_type='application/pdf',
            **self.auth,
        )
        self.assertEqual(upload.status_code, 200)
        StorageAccessGrant.objects.filter(
            object__name='My Report.pdf',
            subject_type='company',
            effect='deny',
        ).delete()

        dav = self.client.generic(
            'PROPFIND',
            f'/dav/{COMPANY_BUCKET_NAME}/',
            **self.auth,
            HTTP_DEPTH='1',
        )
        self.assertEqual(dav.status_code, 207)
        body = dav.content.decode()
        self.assertIn('/dav/company/My%20Report.pdf', body)
        self.assertNotIn('/dav/company/My%20Report.pdf/', body)
        self.assertIn('My Report.pdf', body)  # displayname stays human-readable
        self.assertIn('getcontentlength', body)

        # GET via encoded URL works.
        got = self.client.get(
            f'/dav/{COMPANY_BUCKET_NAME}/My%20Report.pdf',
            **self.auth,
        )
        self.assertEqual(got.status_code, 200)

        # PROPFIND on the file must not synthesize an empty folder.
        file_prop = self.client.generic(
            'PROPFIND',
            f'/dav/{COMPANY_BUCKET_NAME}/My%20Report.pdf',
            **self.auth,
            HTTP_DEPTH='0',
        )
        self.assertEqual(file_prop.status_code, 207)
        self.assertNotIn(b'collection', file_prop.content)
        self.assertIn(b'getcontentlength', file_prop.content)

        missing = self.client.generic(
            'PROPFIND',
            f'/dav/{COMPANY_BUCKET_NAME}/does-not-exist',
            **self.auth,
            HTTP_DEPTH='1',
        )
        self.assertEqual(missing.status_code, 404)

    def test_webdav_respects_path_grants(self):
        """WebDAV listings must match REST ACL: hide private paths, show company-open files."""
        from apps.storage.models import StorageAccessGrant

        ensure_company_bucket(company_id=10)

        # Private folder + nested file (private to user 1).
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/vault/.emptyFolderPlaceholder',
            data=b'',
            content_type='application/octet-stream',
            **self.auth,
        )
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/vault/secret.txt',
            data=b'secret',
            content_type='text/plain',
            **self.auth,
        )

        # Company-open file (upload private, then remove auto company deny).
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/open.txt',
            data=b'hello',
            content_type='text/plain',
            **self.auth,
        )
        StorageAccessGrant.objects.filter(
            resource_type='object',
            object__name='open.txt',
            subject_type='company',
            effect='deny',
        ).delete()

        other_auth = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=2)}'}

        rest = self.client.post(
            f'/storage/v1/object/list/{COMPANY_BUCKET_NAME}',
            {'prefix': '', 'limit': 100},
            format='json',
            **other_auth,
        )
        self.assertEqual(rest.status_code, 200)
        rest_names = [r['name'] for r in rest.json()]
        self.assertIn('open.txt', rest_names)
        self.assertNotIn('vault', rest_names)

        dav = self.client.generic(
            'PROPFIND',
            f'/dav/{COMPANY_BUCKET_NAME}/',
            **other_auth,
            HTTP_DEPTH='1',
        )
        self.assertEqual(dav.status_code, 207)
        body = dav.content.decode()
        self.assertIn('open.txt', body)
        self.assertNotIn('vault', body)
        self.assertNotIn('secret.txt', body)

        # Direct PROPFIND on private folder must be forbidden (not an empty collection).
        denied_folder = self.client.generic(
            'PROPFIND',
            f'/dav/{COMPANY_BUCKET_NAME}/vault',
            **other_auth,
            HTTP_DEPTH='1',
        )
        self.assertEqual(denied_folder.status_code, 403)

        denied_file = self.client.generic(
            'PROPFIND',
            f'/dav/{COMPANY_BUCKET_NAME}/vault/secret.txt',
            **other_auth,
            HTTP_DEPTH='0',
        )
        self.assertEqual(denied_file.status_code, 403)

        # Owner still sees private folder via WebDAV.
        owner = self.client.generic(
            'PROPFIND',
            f'/dav/{COMPANY_BUCKET_NAME}/',
            **self.auth,
            HTTP_DEPTH='1',
        )
        self.assertEqual(owner.status_code, 207)
        self.assertIn(b'vault', owner.content)
        self.assertIn(b'open.txt', owner.content)

    def test_webdav_mkcol_lists_for_creator_only(self):
        ensure_company_bucket(company_id=10)
        created = self.client.generic(
            'MKCOL',
            f'/dav/{COMPANY_BUCKET_NAME}/emptydir',
            **self.auth,
        )
        self.assertEqual(created.status_code, 201)

        owner = self.client.generic(
            'PROPFIND',
            f'/dav/{COMPANY_BUCKET_NAME}/',
            **self.auth,
            HTTP_DEPTH='1',
        )
        self.assertEqual(owner.status_code, 207)
        self.assertIn(b'emptydir', owner.content)

        other_auth = {'HTTP_AUTHORIZATION': f'Bearer {make_token(user_id=2)}'}
        other = self.client.generic(
            'PROPFIND',
            f'/dav/{COMPANY_BUCKET_NAME}/',
            **other_auth,
            HTTP_DEPTH='1',
        )
        self.assertEqual(other.status_code, 207)
        self.assertNotIn(b'emptydir', other.content)

    def test_connector_bucket_read_only(self):
        Bucket.objects.create(
            company_id=10,
            name='sharepoint',
            kind=BucketKind.CONNECTOR,
            connector_provider='sharepoint',
            public=False,
        )
        response = self.client.get('/storage/v1/bucket', **self.auth)
        rows = {row['name']: row for row in response.json()}
        self.assertIn('sharepoint', rows)
        self.assertFalse(rows['sharepoint']['access']['can_write'])
        self.assertEqual(rows['sharepoint']['access']['writers'], 'none')

        denied_write = self.client.post(
            '/storage/v1/object/sharepoint/file.txt',
            data=b'x',
            content_type='text/plain',
            **self.auth,
        )
        self.assertEqual(denied_write.status_code, 403)

    def test_connector_rest_lifecycle_owner(self):
        owner_auth = {'HTTP_AUTHORIZATION': f'Bearer {make_token(is_company_owner=True)}'}

        denied = self.client.post(
            '/storage/v1/connector',
            {
                'name': 'sp-new',
                'connector_provider': 'sharepoint',
                'connector_settings': {'_dev_simulation': {'mode': 'ok'}},
                'credential': 'oauth-refresh-token',
            },
            format='json',
            **self.auth,
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json().get('error'), 'connector_admin_required')

        created = self.client.post(
            '/storage/v1/connector',
            {
                'name': 'sp-new',
                'connector_provider': 'sharepoint',
                'connector_settings': {'_dev_simulation': {'mode': 'ok'}},
                'credential': 'oauth-refresh-token',
            },
            format='json',
            **owner_auth,
        )
        self.assertEqual(created.status_code, 201)
        body = created.json()
        self.assertEqual(body['name'], 'sp-new')
        self.assertTrue(body['credential_configured'])
        self.assertEqual(body['connector_configuration_status'], 'configured')
        self.assertFalse(body['has_connector_issue'])
        self.assertNotIn('credential', body)
        self.assertNotIn('connector_credential_encrypted', body)

        listed = self.client.get('/storage/v1/connector', **owner_auth)
        self.assertEqual(listed.status_code, 200)
        rows = {r['name']: r for r in listed.json()}
        self.assertIn('sp-new', rows)
        self.assertNotIn('connector_last_issue_code', rows['sp-new'])

        buckets = self.client.get('/storage/v1/bucket', **self.auth)
        self.assertEqual(buckets.status_code, 200)
        by_name = {b['name']: b for b in buckets.json()}
        self.assertIn('sp-new', by_name)
        self.assertFalse(by_name['sp-new']['access']['can_write'])
        self.assertEqual(by_name['sp-new']['connector_configuration_status'], 'configured')
        self.assertFalse(by_name['sp-new']['has_connector_issue'])

        bad_nested = self.client.post(
            '/storage/v1/connector',
            {
                'name': 'sp-nested-secret',
                'connector_provider': 'sharepoint',
                'connector_settings': {'display_name': 'x', 'nested': {'client_secret': 'nope'}},
            },
            format='json',
            **owner_auth,
        )
        self.assertEqual(bad_nested.status_code, 400)
        self.assertEqual(bad_nested.json().get('error'), 'settings_secret_key_forbidden')

        failed = self.client.post(
            '/storage/v1/connector',
            {
                'name': 'sp-bad',
                'connector_provider': 'sharepoint',
                'connector_settings': {'_dev_simulation': {'mode': 'error'}},
            },
            format='json',
            **owner_auth,
        )
        self.assertEqual(failed.status_code, 201)
        self.assertTrue(failed.json()['has_connector_issue'])
        self.assertEqual(failed.json()['connector_last_issue_code'], 'dev_simulation_error')

        fixed = self.client.patch(
            '/storage/v1/connector/sp-bad',
            {
                'connector_settings': {'_dev_simulation': {'mode': 'ok'}},
                'credential': 'rotated-token',
            },
            format='json',
            **owner_auth,
        )
        self.assertEqual(fixed.status_code, 200)
        self.assertFalse(fixed.json()['has_connector_issue'])
        self.assertEqual(fixed.json()['connector_configuration_status'], 'configured')

        refreshed = self.client.post('/storage/v1/connector/sp-bad/configuration/check', **owner_auth)
        self.assertEqual(refreshed.status_code, 200)
        self.assertFalse(refreshed.json()['has_connector_issue'])

        with override_settings(DEBUG=False, TEST_MODE=False):
            prod = self.client.post(
                '/storage/v1/connector',
                {
                    'name': 'sp-prod-sim',
                    'connector_provider': 'sharepoint',
                    'connector_settings': {'_dev_simulation': {'mode': 'ok'}},
                    'credential': 'token',
                },
                format='json',
                **owner_auth,
            )
        self.assertEqual(prod.status_code, 400)
        self.assertEqual(prod.json().get('error'), 'simulation_not_allowed')

        deleted = self.client.delete('/storage/v1/connector/sp-bad', **owner_auth)
        self.assertEqual(deleted.status_code, 204)

    def test_connector_legacy_refresh_paths_return_404(self):
        """Removed refresh/test/retry URLs must not map to handlers (no accidental legacy behavior)."""
        owner_auth = {'HTTP_AUTHORIZATION': f'Bearer {make_token(is_company_owner=True)}'}
        created = self.client.post(
            '/storage/v1/connector',
            {
                'name': 'sp-legacy',
                'connector_provider': 'sharepoint',
                'connector_settings': {'_dev_simulation': {'mode': 'ok'}},
                'credential': 'legacy-path-token',
            },
            format='json',
            **owner_auth,
        )
        self.assertEqual(created.status_code, 201)
        detail = created.json()
        self.assertNotIn('connector_last_error', detail)
        self.assertNotIn('connector_credential_encrypted', detail)
        for suffix in ('refresh', 'test', 'retry'):
            gone = self.client.post(f'/storage/v1/connector/sp-legacy/{suffix}', **owner_auth)
            self.assertEqual(
                gone.status_code,
                404,
                msg=f'legacy path /connector/sp-legacy/{suffix} should be removed',
            )

    def test_share_link_expiry_and_max_downloads(self):
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/deck.pdf',
            data=b'%PDF-1.4',
            content_type='application/pdf',
            **self.auth,
        )
        created = self.client.post(
            f'/storage/v1/share/{COMPANY_BUCKET_NAME}/deck.pdf',
            {
                'max_downloads': 1,
                'expires_at': (timezone.now() + timedelta(hours=1)).isoformat(),
            },
            format='json',
            **self.auth,
        )
        self.assertEqual(created.status_code, 201)
        token = created.json()['token']
        self.assertTrue(token)

        # Anonymous redeem (no auth).
        first = self.client.get(f'/storage/v1/share/link/{token}')
        self.assertEqual(first.status_code, 200)
        self.assertEqual(b''.join(first.streaming_content), b'%PDF-1.4')

        second = self.client.get(f'/storage/v1/share/link/{token}')
        self.assertEqual(second.status_code, 410)
        self.assertEqual(second.json().get('error'), 'share_inactive')

        # No public directory of share tokens.
        listing = self.client.get(
            f'/storage/v1/share/{COMPANY_BUCKET_NAME}/deck.pdf',
            **self.auth,
        )
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(len(listing.json()), 1)

    def test_share_link_requires_limit(self):
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/a.txt',
            data=b'a',
            content_type='text/plain',
            **self.auth,
        )
        response = self.client.post(
            f'/storage/v1/share/{COMPANY_BUCKET_NAME}/a.txt',
            {},
            format='json',
            **self.auth,
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json().get('error'), 'share_limit_required')

    def test_share_link_revoke(self):
        self.client.post(
            f'/storage/v1/object/{COMPANY_BUCKET_NAME}/b.txt',
            data=b'b',
            content_type='text/plain',
            **self.auth,
        )
        created = self.client.post(
            f'/storage/v1/share/{COMPANY_BUCKET_NAME}/b.txt',
            {'max_downloads': 10},
            format='json',
            **self.auth,
        )
        token = created.json()['token']
        revoked = self.client.delete(f'/storage/v1/share/link/{token}', **self.auth)
        self.assertEqual(revoked.status_code, 200)
        self.assertIsNotNone(revoked.json().get('revoked_at'))
        response = self.client.get(f'/storage/v1/share/link/{token}')
        self.assertEqual(response.status_code, 410)
