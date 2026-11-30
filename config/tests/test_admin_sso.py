"""Django admin offers Connect with Shellui when admin sign-in is configured (shellui_django.admin_sso)."""

from urllib.parse import parse_qs, urlsplit

from django.test import TestCase, override_settings

SSO = {
    'enabled': True,
    'issuer': 'https://id.example.com',
    'client_id': 'service-admin',
    'client_secret': 'test-client-secret',
    'jwks': None,
    'redirect_uri': '',
}


class AdminSsoWiringTests(TestCase):
    @override_settings(SHELLUI_ADMIN_SSO=SSO)
    def test_login_page_offers_shellui_first_and_keeps_the_password_form(self):
        body = self.client.get('/admin/login/').content.decode()
        self.assertIn('Connect with Shellui', body)
        self.assertIn('id="login-form"', body)
        self.assertLess(body.index('Connect with Shellui'), body.index('id="login-form"'))

    @override_settings(SHELLUI_ADMIN_SSO=SSO)
    def test_start_redirects_to_identity(self):
        response = self.client.get('/admin/sso/start/')
        self.assertEqual(response.status_code, 302)
        target = urlsplit(response['Location'])
        self.assertEqual(f'{target.scheme}://{target.netloc}{target.path}', 'https://id.example.com/oauth/authorize')
        self.assertEqual(parse_qs(target.query)['redirect_uri'], ['http://testserver/admin/sso/callback/'])

    @override_settings(SHELLUI_ADMIN_SSO={'enabled': False})
    def test_off_shows_only_the_password_form(self):
        self.assertNotIn('Connect with Shellui', self.client.get('/admin/login/').content.decode())
        self.assertEqual(self.client.get('/admin/sso/start/').status_code, 404)
