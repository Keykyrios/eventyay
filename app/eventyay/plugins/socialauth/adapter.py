import functools
import logging
from typing import cast

import requests
from allauth.account.models import EmailAddress
from allauth.core.exceptions import ImmediateHttpResponse
from allauth.socialaccount import app_settings
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter
from django.conf import settings
from django.http import HttpRequest, HttpResponseRedirect
from django.urls import reverse

from eventyay.base.models import User

logger = logging.getLogger(__name__)


class CustomSocialAccountAdapter(DefaultSocialAccountAdapter):
    # Override to setup User-Agent to follow Wikimedia policy
    # https://foundation.wikimedia.org/wiki/Policy:Wikimedia_Foundation_User-Agent_Policy
    def get_requests_session(self):
        # The self.request was populated by BaseAdapter.
        dj_request = cast(HttpRequest, self.request)
        site_url = dj_request.build_absolute_uri('/')
        try:
            contact = settings.ADMINS[0][1]
        except (AttributeError, IndexError):
            contact = 'webmaster@eventyay.com'
        user_agent = f'eventyay/1.0 ({site_url}; {contact})'

        session = requests.Session()
        session.headers.update({'User-Agent': user_agent})
        session.request = functools.partial(session.request, timeout=app_settings.REQUESTS_TIMEOUT)
        return session

    def pre_social_login(self, request, sociallogin):
        """Auto-connect social accounts to existing users with matching emails.

        When a user registered via email/password and later tries to log in via
        a social provider (e.g., Wikimedia), allauth cannot find a verified
        EmailAddress record for the existing user (because the custom registration
        flow does not create one). Without this override, allauth sends an
        "Account Already Exists" email instead of linking the accounts.

        This method intercepts the social login flow to:
        1. Find the existing user by email.
        2. Ensure an allauth EmailAddress record exists so that
           SOCIALACCOUNT_EMAIL_AUTHENTICATION_AUTO_CONNECT works correctly.
        3. Connect the social account to the existing user.

        Ref: https://github.com/fossasia/eventyay/issues/3351
        """
        # If the social account is already connected to a user, nothing to do.
        if sociallogin.is_existing:
            return

        # Extract the email from the social login data.
        email = None
        if sociallogin.email_addresses:
            email = sociallogin.email_addresses[0].email
        if not email:
            return

        # Check if a user with this email already exists.
        try:
            existing_user = User.objects.get(email__iexact=email)
        except User.DoesNotExist:
            return

        # Ensure allauth has a verified EmailAddress record for the existing user.
        # Users created through the custom registration flow lack this record,
        # which prevents allauth's email-based auto-connect from working.
        EmailAddress.objects.get_or_create(
            user=existing_user,
            email=existing_user.email,
            defaults={
                'verified': True,
                'primary': True,
            },
        )

        # Connect the social account to the existing user.
        sociallogin.connect(request, existing_user)

    def on_authentication_error(self, request, provider, error=None, exception=None, extra_context=None):
        logger.error('Error while authorizing with %s: %s - %s', provider, error, exception)
        raise ImmediateHttpResponse(HttpResponseRedirect(reverse('control:index')))
