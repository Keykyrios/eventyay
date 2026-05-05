import re
from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlparse

import pytest
from allauth.account.models import EmailAddress
from allauth.socialaccount.models import SocialLogin
from django.http import HttpResponseRedirect
from django.test import RequestFactory
from django.urls import reverse

from eventyay.base.models import User
from eventyay.base.settings import GlobalSettingsObject
from eventyay.plugins.socialauth.adapter import CustomSocialAccountAdapter
from eventyay.plugins.socialauth.views import OAuthReturnView



@pytest.fixture
def preferred_login_providers():
    GlobalSettingsObject().settings.set(
        'login_providers',
        {
            'mediawiki': {
                'state': False,
                'client_id': '',
                'secret': '',
                'is_preferred': False,
            },
            'github': {
                'state': True,
                'client_id': 'github-client',
                'secret': 'github-secret',
                'is_preferred': True,
            },
            'google': {
                'state': True,
                'client_id': 'google-client',
                'secret': 'google-secret',
                'is_preferred': False,
            },
        },
    )


@pytest.mark.django_db
def test_preferred_provider_renders_before_email_form(client, preferred_login_providers):
    response = client.get(reverse('eventyay_common:auth.login'))

    assert response.status_code == 200
    assert response.text.index('Login with Github') < response.text.index("id='login-form'")
    assert 'login-option-primary' in response.text
    assert 'login-options-secondary-group' in response.text
    assert 'login-separator-label' in response.text
    assert 'or use the following:' not in response.text
    assert response.text.count('login-option-secondary') == 2


@pytest.mark.django_db
def test_failed_email_login_keeps_native_form_expanded(client, preferred_login_providers):
    user = User.objects.create_user('dummy@dummy.dummy', 'dummy')

    response = client.post(
        reverse('eventyay_common:auth.login'),
        data={
            'email': user.email,
            'password': 'wrong-password',
        },
    )

    assert response.status_code == 200
    match = re.search(r"id=['\"]login-form['\"]\s+class=['\"]([^'\"]*)['\"]", response.text)
    assert match is not None
    classes = match.group(1).split()
    assert 'collapse' not in classes or 'in' in classes
    assert 'This combination of credentials is not known to our system.' in response.text


@pytest.mark.django_db
def test_oauth_return_keeps_long_session_for_oauth2_handoff(client, monkeypatch):
    oauth2_params = {
        'response_type': 'code',
        'client_id': 'oauth-client',
        'redirect_uri': 'https://example.com/callback',
        'scope': 'profile',
        'state': 'expected-state',
    }
    session = client.session
    session['oauth2_params'] = oauth2_params
    session['socialauth_keep_logged_in'] = True
    session.save()

    captured = {}

    def fake_process_login_and_set_cookie(request, user, keep_logged_in):
        captured['keep_logged_in'] = keep_logged_in
        response = HttpResponseRedirect('/after-login/')
        response.set_cookie('sso_token', 'test-token')
        return response

    monkeypatch.setattr(
        'eventyay.plugins.socialauth.views.process_login_and_set_cookie',
        fake_process_login_and_set_cookie,
    )
    monkeypatch.setattr(
        'eventyay.plugins.socialauth.views.reverse',
        lambda name: '/oauth/authorize/' if name == 'eventyay_common:oauth2_provider.authorize' else reverse(name),
    )
    monkeypatch.setattr(
        OAuthReturnView,
        'get_or_create_user',
        lambda self, request: object(),
    )

    response = client.get(reverse('plugins:socialauth:social.oauth.return'))

    assert response.status_code == 302
    assert captured['keep_logged_in'] is True
    assert 'sso_token' in response.cookies
    assert 'socialauth_keep_logged_in' not in client.session

    parsed_redirect = urlparse(response['Location'])
    assert parsed_redirect.path == '/oauth/authorize/'
    assert parse_qs(parsed_redirect.query) == {key: [value] for key, value in oauth2_params.items()}


# --- Tests for pre_social_login auto-connect (Issue #3351) ---


def _make_sociallogin(email=None, is_existing=False):
    """Create a minimal SocialLogin for testing pre_social_login."""
    sociallogin = MagicMock(spec=SocialLogin)
    sociallogin.is_existing = is_existing
    if email:
        email_obj = MagicMock()
        email_obj.email = email
        sociallogin.email_addresses = [email_obj]
    else:
        sociallogin.email_addresses = []
    return sociallogin


@pytest.mark.django_db
def test_pre_social_login_connects_existing_user():
    """When an existing user logs in via OAuth, the social account should
    be connected to the existing user instead of sending 'Account Already Exists'."""
    existing_user = User.objects.create_user('test@example.com', 'password123')
    sociallogin = _make_sociallogin(email='test@example.com')

    adapter = CustomSocialAccountAdapter.__new__(CustomSocialAccountAdapter)
    request = RequestFactory().get('/')

    adapter.pre_social_login(request, sociallogin)

    # The social login should have been connected to the existing user.
    sociallogin.connect.assert_called_once_with(request, existing_user)


@pytest.mark.django_db
def test_pre_social_login_creates_email_address_record():
    """pre_social_login should create a verified EmailAddress record for existing
    users who registered through the custom flow (which does not create one)."""
    existing_user = User.objects.create_user('test@example.com', 'password123')
    assert not EmailAddress.objects.filter(user=existing_user).exists()

    sociallogin = _make_sociallogin(email='test@example.com')
    adapter = CustomSocialAccountAdapter.__new__(CustomSocialAccountAdapter)
    request = RequestFactory().get('/')

    adapter.pre_social_login(request, sociallogin)

    email_record = EmailAddress.objects.get(user=existing_user)
    assert email_record.verified is True
    assert email_record.primary is True


@pytest.mark.django_db
def test_pre_social_login_preserves_existing_email_address():
    """If the user already has an EmailAddress record, pre_social_login should
    not create a duplicate."""
    existing_user = User.objects.create_user('test@example.com', 'password123')
    EmailAddress.objects.create(
        user=existing_user, email='test@example.com', verified=True, primary=True
    )

    sociallogin = _make_sociallogin(email='test@example.com')
    adapter = CustomSocialAccountAdapter.__new__(CustomSocialAccountAdapter)
    request = RequestFactory().get('/')

    adapter.pre_social_login(request, sociallogin)

    assert EmailAddress.objects.filter(user=existing_user).count() == 1
    sociallogin.connect.assert_called_once()


@pytest.mark.django_db
def test_pre_social_login_skips_new_user():
    """When no user exists with the email, pre_social_login should do nothing
    and let allauth create a new account normally."""
    sociallogin = _make_sociallogin(email='newuser@example.com')
    adapter = CustomSocialAccountAdapter.__new__(CustomSocialAccountAdapter)
    request = RequestFactory().get('/')

    adapter.pre_social_login(request, sociallogin)

    sociallogin.connect.assert_not_called()


@pytest.mark.django_db
def test_pre_social_login_skips_already_connected():
    """If the social account is already connected (is_existing=True),
    pre_social_login should not attempt to re-connect."""
    sociallogin = _make_sociallogin(email='test@example.com', is_existing=True)
    adapter = CustomSocialAccountAdapter.__new__(CustomSocialAccountAdapter)
    request = RequestFactory().get('/')

    adapter.pre_social_login(request, sociallogin)

    sociallogin.connect.assert_not_called()


@pytest.mark.django_db
def test_pre_social_login_skips_no_email():
    """If the social login provides no email, pre_social_login should
    do nothing and not raise."""
    sociallogin = _make_sociallogin(email=None)
    adapter = CustomSocialAccountAdapter.__new__(CustomSocialAccountAdapter)
    request = RequestFactory().get('/')

    adapter.pre_social_login(request, sociallogin)

    sociallogin.connect.assert_not_called()


@pytest.mark.django_db
def test_pre_social_login_case_insensitive_email():
    """Email matching should be case-insensitive."""
    existing_user = User.objects.create_user('test@example.com', 'password123')
    sociallogin = _make_sociallogin(email='Test@Example.COM')

    adapter = CustomSocialAccountAdapter.__new__(CustomSocialAccountAdapter)
    request = RequestFactory().get('/')

    adapter.pre_social_login(request, sociallogin)

    sociallogin.connect.assert_called_once_with(request, existing_user)

