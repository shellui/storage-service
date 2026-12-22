"""HTTP views for per-app JSON documents and files."""

from __future__ import annotations

import io
import json

from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema
from rest_framework.parsers import BaseParser, FormParser, JSONParser, MultiPartParser
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.authapi.permissions import IsAuthenticatedPrincipal

from .app_buckets import (
    app_usage_summary,
    browse_file,
    browse_listing,
    clear_app_scope,
    delete_app_bucket,
    delete_file,
    delete_files,
    delete_json_document,
    get_file,
    get_json_document,
    isoformat,
    list_app_buckets,
    list_files,
    list_json_documents,
    put_file,
    put_json_document,
)
from .downloads import build_download_response
from .serializers import ErrorSerializer
from .services import StorageError

_APP_ERRORS = {
    400: ErrorSerializer,
    401: ErrorSerializer,
    403: ErrorSerializer,
    404: ErrorSerializer,
    412: ErrorSerializer,
    413: ErrorSerializer,
    429: ErrorSerializer,
}

APP_ID_PARAM = OpenApiParameter(
    'app_id',
    str,
    OpenApiParameter.PATH,
    description='App slug, for example `notes` or `acme/notes`.',
)
SCOPE_PARAM = OpenApiParameter(
    'scope',
    str,
    OpenApiParameter.PATH,
    enum=['company', 'me'],
    description='`company` is shared app data. `me` is the caller only.',
)
KEY_PARAM = OpenApiParameter('key', str, OpenApiParameter.PATH, description='JSON document key.')
PATH_PARAM = OpenApiParameter('path', str, OpenApiParameter.PATH, description='Relative file path.')
IF_MATCH = OpenApiParameter('If-Match', str, OpenApiParameter.HEADER, required=False)
IF_NONE_MATCH = OpenApiParameter('If-None-Match', str, OpenApiParameter.HEADER, required=False)
APP_NAME_HEADER = OpenApiParameter(
    'X-Shellui-App-Name',
    str,
    OpenApiParameter.HEADER,
    required=False,
    description='Optional display name stored on the app bucket.',
)


class OctetStreamParser(BaseParser):
    media_type = 'application/octet-stream'

    def parse(self, stream, media_type=None, parser_context=None):
        return stream


class AnyBinaryParser(BaseParser):
    media_type = '*/*'

    def parse(self, stream, media_type=None, parser_context=None):
        return stream


def _error(exc: StorageError) -> Response:
    return Response(
        {'statusCode': str(exc.status), 'error': exc.code, 'message': str(exc)},
        status=exc.status,
    )


def _app_name(request) -> str:
    return (request.headers.get('X-Shellui-App-Name') or '').strip()


def _json_body(request) -> bytes:
    raw = request.body or b''
    if raw:
        return raw
    if request.data is None:
        return b''
    if isinstance(request.data, (bytes, bytearray)):
        return bytes(request.data)
    return json.dumps(request.data, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def _upload_fileobj(request):
    if hasattr(request.data, 'get') and request.FILES:
        uploaded = request.FILES.get('file') or next(iter(request.FILES.values()), None)
        if uploaded is not None:
            return uploaded, uploaded.content_type or request.content_type
    data = request.data
    if hasattr(data, 'read'):
        return data, request.content_type
    raw = request.body or b''
    return io.BytesIO(raw), request.content_type


def _upsert_requested(request, *, default: bool) -> bool:
    query = str(request.query_params.get('upsert') or '').lower()
    header = str(request.headers.get('x-upsert') or '').lower()
    if query in {'true', '1', 'yes'} or header in {'true', '1', 'yes'}:
        return True
    if query in {'false', '0', 'no'}:
        return False
    return default


def _document_payload(obj, value) -> dict:
    return {
        'key': obj.name.rsplit('/', 1)[-1][: -len('.json')],
        'value': value,
        'etag': obj.etag,
        'size': obj.size,
        'updated_at': isoformat(obj.updated_at),
    }


class AppBucketListView(APIView):
    permission_classes = [IsAuthenticatedPrincipal]

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_list',
        responses={200: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def get(self, request):
        try:
            return Response(list_app_buckets(principal=request.user))
        except StorageError as exc:
            return _error(exc)


class AppUsageView(APIView):
    permission_classes = [IsAuthenticatedPrincipal]

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_usage_retrieve',
        parameters=[APP_ID_PARAM],
        responses={200: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def get(self, request, app_id):
        try:
            return Response(app_usage_summary(principal=request.user, app_id=app_id))
        except StorageError as exc:
            return _error(exc)


class AppJsonListView(APIView):
    permission_classes = [IsAuthenticatedPrincipal]

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_data_list',
        parameters=[APP_ID_PARAM, SCOPE_PARAM],
        responses={200: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def get(self, request, app_id, scope):
        try:
            return Response(list_json_documents(principal=request.user, app_id=app_id, scope=scope))
        except StorageError as exc:
            return _error(exc)


class AppJsonDetailView(APIView):
    permission_classes = [IsAuthenticatedPrincipal]
    parser_classes = [JSONParser, OctetStreamParser, AnyBinaryParser]

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_data_retrieve',
        parameters=[APP_ID_PARAM, SCOPE_PARAM, KEY_PARAM],
        responses={200: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def get(self, request, app_id, scope, key):
        try:
            obj, value = get_json_document(
                principal=request.user, app_id=app_id, scope=scope, key=key
            )
        except StorageError as exc:
            return _error(exc)
        response = Response(_document_payload(obj, value))
        if obj.etag:
            response['ETag'] = f'"{obj.etag}"'
        return response

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_data_update',
        parameters=[APP_ID_PARAM, SCOPE_PARAM, KEY_PARAM, IF_MATCH, IF_NONE_MATCH, APP_NAME_HEADER],
        request=OpenApiTypes.OBJECT,
        responses={200: OpenApiTypes.OBJECT, 201: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def put(self, request, app_id, scope, key):
        try:
            obj, created = put_json_document(
                principal=request.user,
                app_id=app_id,
                scope=scope,
                key=key,
                raw=_json_body(request),
                if_match=request.headers.get('If-Match'),
                if_none_match=request.headers.get('If-None-Match'),
                app_name=_app_name(request),
                request=request,
            )
        except StorageError as exc:
            return _error(exc)
        payload = {
            'key': key,
            'etag': obj.etag,
            'size': obj.size,
            'updated_at': isoformat(obj.updated_at),
        }
        response = Response(payload, status=201 if created else 200)
        if obj.etag:
            response['ETag'] = f'"{obj.etag}"'
        return response

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_data_destroy',
        parameters=[APP_ID_PARAM, SCOPE_PARAM, KEY_PARAM, IF_MATCH],
        responses={200: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def delete(self, request, app_id, scope, key):
        try:
            delete_json_document(
                principal=request.user,
                app_id=app_id,
                scope=scope,
                key=key,
                if_match=request.headers.get('If-Match'),
                request=request,
            )
        except StorageError as exc:
            return _error(exc)
        return Response({'deleted': True, 'key': key})


class AppFileListView(APIView):
    permission_classes = [IsAuthenticatedPrincipal]

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_files_list',
        parameters=[
            APP_ID_PARAM,
            SCOPE_PARAM,
            OpenApiParameter('prefix', str, OpenApiParameter.QUERY, required=False),
        ],
        responses={200: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def get(self, request, app_id, scope):
        try:
            return Response(
                list_files(
                    principal=request.user,
                    app_id=app_id,
                    scope=scope,
                    prefix=request.query_params.get('prefix') or '',
                )
            )
        except StorageError as exc:
            return _error(exc)


@method_decorator(csrf_exempt, name='dispatch')
class AppFileDetailView(APIView):
    permission_classes = [IsAuthenticatedPrincipal]
    parser_classes = [MultiPartParser, FormParser, OctetStreamParser, AnyBinaryParser, JSONParser]

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_files_retrieve',
        parameters=[APP_ID_PARAM, SCOPE_PARAM, PATH_PARAM],
        responses={200: OpenApiResponse(response=OpenApiTypes.BINARY), **_APP_ERRORS},
    )
    def get(self, request, app_id, scope, path):
        try:
            obj = get_file(principal=request.user, app_id=app_id, scope=scope, path=path)
        except StorageError as exc:
            return _error(exc)
        return build_download_response(obj, as_attachment=True)

    def _upload(self, request, app_id, scope, path, *, default_upsert: bool):
        try:
            fileobj, content_type = _upload_fileobj(request)
            obj, created = put_file(
                principal=request.user,
                app_id=app_id,
                scope=scope,
                path=path,
                fileobj=fileobj,
                content_type=content_type,
                upsert=_upsert_requested(request, default=default_upsert),
                app_name=_app_name(request),
                request=request,
            )
        except StorageError as exc:
            return _error(exc)
        payload = {
            'path': path,
            'etag': obj.etag,
            'size': obj.size,
            'mime_type': obj.mime_type,
            'updated_at': isoformat(obj.updated_at),
        }
        response = Response(payload, status=201 if created else 200)
        if obj.etag:
            response['ETag'] = f'"{obj.etag}"'
        return response

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_files_create',
        parameters=[
            APP_ID_PARAM,
            SCOPE_PARAM,
            PATH_PARAM,
            OpenApiParameter('upsert', str, OpenApiParameter.QUERY, required=False),
            APP_NAME_HEADER,
        ],
        request=OpenApiTypes.BINARY,
        responses={200: OpenApiTypes.OBJECT, 201: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def post(self, request, app_id, scope, path):
        # POST /files/{scope}/delete with {"paths": [...]} is batch delete.
        # A stored file named delete still uses GET, PUT, and DELETE on this path.
        content_type = (request.content_type or '').split(';', 1)[0].strip().lower()
        if path == 'delete' and content_type == 'application/json':
            return AppFileBatchDeleteView().post(request, app_id, scope)
        return self._upload(request, app_id, scope, path, default_upsert=False)

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_files_update',
        parameters=[
            APP_ID_PARAM,
            SCOPE_PARAM,
            PATH_PARAM,
            OpenApiParameter('upsert', str, OpenApiParameter.QUERY, required=False),
            APP_NAME_HEADER,
        ],
        request=OpenApiTypes.BINARY,
        responses={200: OpenApiTypes.OBJECT, 201: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def put(self, request, app_id, scope, path):
        return self._upload(request, app_id, scope, path, default_upsert=True)

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_files_destroy',
        parameters=[APP_ID_PARAM, SCOPE_PARAM, PATH_PARAM],
        responses={200: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def delete(self, request, app_id, scope, path):
        try:
            delete_file(
                principal=request.user,
                app_id=app_id,
                scope=scope,
                path=path,
                request=request,
            )
        except StorageError as exc:
            return _error(exc)
        return Response({'deleted': True, 'path': path})


class AppFileBatchDeleteView(APIView):
    permission_classes = [IsAuthenticatedPrincipal]
    parser_classes = [JSONParser]

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_files_delete_many',
        parameters=[APP_ID_PARAM, SCOPE_PARAM],
        request=OpenApiTypes.OBJECT,
        responses={200: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def post(self, request, app_id, scope):
        body = request.data if isinstance(request.data, dict) else {}
        if not body and request.body:
            try:
                parsed = json.loads(request.body.decode('utf-8'))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = {}
            if isinstance(parsed, dict):
                body = parsed
        paths = body.get('paths') or []
        if not isinstance(paths, list):
            return _error(StorageError('paths must be a list.', status=400, code='invalid_path'))
        try:
            deleted = delete_files(
                principal=request.user,
                app_id=app_id,
                scope=scope,
                paths=[str(item) for item in paths],
                request=request,
            )
        except StorageError as exc:
            return _error(exc)
        return Response({'deleted': deleted})


class AppBrowseView(APIView):
    permission_classes = [IsAuthenticatedPrincipal]

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_browse_list',
        parameters=[
            APP_ID_PARAM,
            OpenApiParameter('prefix', str, OpenApiParameter.QUERY, required=False),
        ],
        responses={200: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def get(self, request, app_id):
        try:
            return Response(
                browse_listing(
                    principal=request.user,
                    app_id=app_id,
                    prefix=request.query_params.get('prefix') or '',
                )
            )
        except StorageError as exc:
            return _error(exc)


class AppBrowseFileView(APIView):
    permission_classes = [IsAuthenticatedPrincipal]

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_browse_retrieve',
        parameters=[APP_ID_PARAM, PATH_PARAM],
        responses={200: OpenApiResponse(response=OpenApiTypes.BINARY), **_APP_ERRORS},
    )
    def get(self, request, app_id, path):
        try:
            obj = browse_file(principal=request.user, app_id=app_id, path=path)
        except StorageError as exc:
            return _error(exc)
        return build_download_response(obj, as_attachment=False)


class AppClearView(APIView):
    permission_classes = [IsAuthenticatedPrincipal]

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_clear_create',
        parameters=[APP_ID_PARAM],
        request=OpenApiTypes.OBJECT,
        responses={200: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def post(self, request, app_id):
        body = request.data if isinstance(request.data, dict) else {}
        try:
            result = clear_app_scope(
                principal=request.user,
                app_id=app_id,
                scope=str(body.get('scope') or ''),
                request=request,
            )
        except StorageError as exc:
            return _error(exc)
        return Response(result)


class AppBucketDeleteView(APIView):
    permission_classes = [IsAuthenticatedPrincipal]

    @extend_schema(
        tags=['app-storage'],
        operation_id='storage_v1_apps_bucket_destroy',
        parameters=[APP_ID_PARAM],
        responses={200: OpenApiTypes.OBJECT, **_APP_ERRORS},
    )
    def delete(self, request, app_id):
        try:
            result = delete_app_bucket(principal=request.user, app_id=app_id, request=request)
        except StorageError as exc:
            return _error(exc)
        return Response(result)
