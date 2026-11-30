"""URL configuration for storage-service."""

from django.conf import settings
from django.urls import include, path
from django.views.decorators.clickjacking import xframe_options_exempt
from drf_spectacular.views import (
    SpectacularAPIView,
    SpectacularRedocView,
    SpectacularSwaggerView,
)
from shellui_django.admin_sso.urls import admin_urlpatterns

from apps.actions.company_deletion_views import CompanyDeletionView
from apps.storage.mcp_oauth import OAuthProtectedResourceMetadataView
from apps.storage.mcp_views import mcp_endpoint
from apps.actions.scheduled_job_views import (
    ScheduledJobRunDetailView,
    ScheduledJobRunsView,
    ScheduledJobsView,
)
from apps.storage.admin import storage_admin_site

from . import views
from .service_signing import jwks_view

urlpatterns = [
    path('', views.root, name='root'),
    path('.well-known/jwks.json', jwks_view, name='jwks'),
    path(
        '.well-known/oauth-protected-resource',
        OAuthProtectedResourceMetadataView.as_view(),
        name='mcp-oauth-protected-resource',
    ),
    path('mcp', mcp_endpoint, name='mcp'),
    path('api/v1/scheduled-jobs', ScheduledJobsView.as_view(), name='storage-scheduled-jobs'),
    path(
        'api/v1/scheduled-jobs/runs/<int:pk>',
        ScheduledJobRunDetailView.as_view(),
        name='storage-scheduled-job-run',
    ),
    path(
        'api/v1/scheduled-jobs/<str:job>/runs',
        ScheduledJobRunsView.as_view(),
        name='storage-scheduled-job-runs',
    ),
    path('api/v1/actions/', include('apps.actions.urls')),
    path('api/v1/internal/company-deletions', CompanyDeletionView.as_view(), name='internal-company-deletions'),
    path('storage/v1/', include('apps.storage.urls')),
    path('api/schema/', SpectacularAPIView.as_view(), name='schema'),
    path(
        'api/docs/',
        xframe_options_exempt(SpectacularSwaggerView.as_view(url_name='schema')),
        name='swagger-ui',
    ),
    path(
        'api/docs/redoc/',
        xframe_options_exempt(SpectacularRedocView.as_view(url_name='schema')),
        name='redoc',
    ),
]

if settings.DJANGO_ADMIN_ENABLED:
    urlpatterns[1:1] = admin_urlpatterns(storage_admin_site)

if settings.WEBDAV_ENABLED:
    urlpatterns.append(
        path(settings.WEBDAV_PATH_PREFIX.strip('/') + '/', include('apps.webdav.urls')),
    )

handler400 = 'config.errors.bad_request'
handler403 = 'config.errors.permission_denied'
handler404 = 'config.errors.page_not_found'
handler500 = 'config.errors.server_error'
