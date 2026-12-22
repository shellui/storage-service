from django.urls import path, re_path

from . import app_views, views

# App ids may contain one slash (`acme/notes`). Keep this ahead of generic object routes.
_APP_ID = r'(?P<app_id>[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)'
_SCOPE = r'(?P<scope>company|me)'

urlpatterns = [
    path('health', views.HealthView.as_view(), name='storage-health'),
    path('apps', app_views.AppBucketListView.as_view(), name='app-bucket-list'),
    re_path(rf'^apps/{_APP_ID}/usage$', app_views.AppUsageView.as_view(), name='app-usage'),
    re_path(rf'^apps/{_APP_ID}/browse$', app_views.AppBrowseView.as_view(), name='app-browse'),
    re_path(
        rf'^apps/{_APP_ID}/browse/(?P<path>.+)$',
        app_views.AppBrowseFileView.as_view(),
        name='app-browse-file',
    ),
    re_path(rf'^apps/{_APP_ID}/clear$', app_views.AppClearView.as_view(), name='app-clear'),
    re_path(rf'^apps/{_APP_ID}/bucket$', app_views.AppBucketDeleteView.as_view(), name='app-bucket-delete'),
    re_path(
        rf'^apps/{_APP_ID}/data/{_SCOPE}$',
        app_views.AppJsonListView.as_view(),
        name='app-json-list',
    ),
    re_path(
        rf'^apps/{_APP_ID}/data/{_SCOPE}/(?P<key>[^/]+)$',
        app_views.AppJsonDetailView.as_view(),
        name='app-json-detail',
    ),
    re_path(
        rf'^apps/{_APP_ID}/files/{_SCOPE}/delete$',
        app_views.AppFileBatchDeleteView.as_view(),
        name='app-file-batch-delete',
    ),
    re_path(
        rf'^apps/{_APP_ID}/files/{_SCOPE}$',
        app_views.AppFileListView.as_view(),
        name='app-file-list',
    ),
    re_path(
        rf'^apps/{_APP_ID}/files/{_SCOPE}/(?P<path>.+)$',
        app_views.AppFileDetailView.as_view(),
        name='app-file-detail',
    ),
    path('bucket', views.BucketListCreateView.as_view(), name='bucket-list'),
    path('bucket/<slug:bucket_id>', views.BucketDetailView.as_view(), name='bucket-detail'),
    path('bucket/<slug:bucket_id>/empty', views.BucketEmptyView.as_view(), name='bucket-empty'),
    path('connector', views.ConnectorListCreateView.as_view(), name='connector-list'),
    path('connector/<slug:connector_id>', views.ConnectorDetailView.as_view(), name='connector-detail'),
    path(
        'connector/<slug:connector_id>/configuration/check',
        views.ConnectorConfigurationCheckView.as_view(),
        name='connector-configuration-check',
    ),
    path(
        'connector/<slug:connector_id>/configuration/validate',
        views.ConnectorConfigurationValidateView.as_view(),
        name='connector-configuration-validate',
    ),
    path(
        'connector/<slug:connector_id>/configuration/retry',
        views.ConnectorConfigurationRetryView.as_view(),
        name='connector-configuration-retry',
    ),
    path('access/grant', views.AccessGrantListCreateView.as_view(), name='access-grant-list'),
    path(
        'access/grant/<uuid:grant_id>',
        views.AccessGrantDetailView.as_view(),
        name='access-grant-detail',
    ),
    path('share/link/<str:token>', views.ShareLinkView.as_view(), name='share-link'),
    re_path(
        r'^share/(?P<bucket_id>[^/]+)/(?P<object_path>.+)$',
        views.ObjectShareView.as_view(),
        name='object-share',
    ),
    path('object/list/<slug:bucket_id>', views.ObjectListView.as_view(), name='object-list'),
    path('object/id/<uuid:object_id>', views.ObjectByIdView.as_view(), name='object-by-id'),
    path('object/prefix/<slug:bucket_id>', views.ObjectPrefixView.as_view(), name='object-prefix'),
    path('object/move', views.ObjectMoveView.as_view(), name='object-move'),
    path('object/copy', views.ObjectCopyView.as_view(), name='object-copy'),
    path('object/<slug:bucket_id>', views.ObjectDeleteManyView.as_view(), name='object-delete-many'),
    re_path(
        r'^object/sign/(?P<bucket_id>[^/]+)/(?P<object_path>.+)$',
        views.ObjectSignPathView.as_view(),
        name='object-sign',
    ),
    path('object/sign/<slug:bucket_id>', views.ObjectSignBodyView.as_view(), name='object-sign-body'),
    re_path(
        r'^object/info/authenticated/(?P<bucket_id>[^/]+)/(?P<object_path>.+)$',
        views.ObjectAuthenticatedInfoView.as_view(),
        name='object-info-auth',
    ),
    re_path(
        r'^object/info/public/(?P<bucket_id>[^/]+)/(?P<object_path>.+)$',
        views.ObjectPublicInfoView.as_view(),
        name='object-info-public',
    ),
    re_path(
        r'^object/public/(?P<bucket_id>[^/]+)/(?P<object_path>.+)$',
        views.ObjectPublicDownloadView.as_view(),
        name='object-public',
    ),
    re_path(
        r'^object/authenticated/(?P<bucket_id>[^/]+)/(?P<object_path>.+)$',
        views.ObjectDownloadView.as_view(),
        name='object-authenticated',
    ),
    re_path(
        r'^object/(?P<bucket_id>[^/]+)/(?P<object_path>.+)$',
        views.ObjectResourceView.as_view(),
        name='object-resource',
    ),
    path('quota', views.QuotaView.as_view(), name='quota'),
    path('stats', views.StatsView.as_view(), name='storage-stats'),
    path('quota/company/<int:company_id>', views.CompanyQuotaAdminView.as_view(), name='quota-company'),
    path(
        'quota/company/<int:company_id>/user/<int:user_id>',
        views.UserQuotaAdminView.as_view(),
        name='quota-user',
    ),
]
