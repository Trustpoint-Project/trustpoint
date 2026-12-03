# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""REST Framework authentication for service accounts."""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING, cast

from django.utils.crypto import constant_time_compare, salted_hmac
from django.utils.translation import gettext_lazy as _
from drf_spectacular.extensions import OpenApiAuthenticationExtension
from rest_framework import exceptions
from rest_framework.authentication import BaseAuthentication
from rest_framework_simplejwt.authentication import JWTAuthentication

from .authentication import ServiceAccountBackend
from .models import ServiceAccountCredential, TrustpointUser

if TYPE_CHECKING:
    from django.http import HttpRequest
    from rest_framework_simplejwt.tokens import Token


class EntitledJWTAuthentication(JWTAuthentication):
    """Recheck account policy and REST entitlement on every bearer request."""

    # SimpleJWT's return-only AuthUser TypeVar cannot describe our concrete user model.
    def get_user(self, validated_token: Token) -> TrustpointUser:  # type: ignore[override]
        """Retain JWT revocation checks before applying current account policy."""
        from .oauth2_views import api_user_authentication_rule  # noqa: PLC0415

        if validated_token.get('tp_resource_type') == 'mcp' or validated_token.get('tp_resource'):
            raise exceptions.AuthenticationFailed(_('This token is not valid for the REST API.'))
        user = cast('TrustpointUser', super().get_user(validated_token))
        if not api_user_authentication_rule(user):
            raise exceptions.AuthenticationFailed(_('User is not permitted to use the REST API.'))
        client_id = validated_token.get('svc_client_id')
        if client_id:
            credential = ServiceAccountCredential.objects.filter(
                client_id=client_id,
                service_account=user,
                is_active=True,
            ).first()
            fingerprint = salted_hmac(
                'users.service-account-credential',
                credential.hashed_secret if credential is not None else '',
            ).hexdigest()
            if (
                credential is None
                or not credential.is_valid()
                or not constant_time_compare(
                    str(validated_token.get('svc_credential_fingerprint', '')),
                    fingerprint,
                )
            ):
                raise exceptions.AuthenticationFailed(_('The service account credential is no longer active.'))
        return user


class ServiceAccountAuthentication(BaseAuthentication):
    """DRF authentication class for service accounts using standard OAuth client credentials."""

    @staticmethod
    def _parse_basic_credentials(auth_header: str) -> tuple[str, str]:
        """Parse an HTTP Basic authorization header for client_id:client_secret."""
        try:
            credentials = base64.b64decode(auth_header[6:], validate=True).decode('utf-8')
        except (ValueError, UnicodeDecodeError) as exc:
            msg = _('Invalid service account credentials format. Use: Basic base64(client_id:client_secret)')
            raise exceptions.AuthenticationFailed(msg) from exc

        try:
            client_id, secret = credentials.split(':', 1)
        except ValueError as exc:
            msg = _('Invalid service account credentials format. Use: Basic base64(client_id:client_secret)')
            raise exceptions.AuthenticationFailed(msg) from exc

        return client_id.strip(), secret.strip()

    def _authenticate_credentials(
        self,
        request: HttpRequest,
        client_id: str,
        secret: str,
    ) -> tuple[TrustpointUser, None]:
        """Verify the supplied client credentials against the backend."""
        if not client_id or not secret:
            msg = _('Invalid service account credentials format. Use: Basic base64(client_id:client_secret)')
            raise exceptions.AuthenticationFailed(msg)

        backend = ServiceAccountBackend()
        user = backend.authenticate(request=request, client_id=client_id, secret=secret)

        if user is None:
            msg = _('Invalid service account credentials.')
            raise exceptions.AuthenticationFailed(msg)

        if user.account_type != TrustpointUser.AccountType.SERVICE:
            msg = _('This authentication method is only for service accounts.')
            raise exceptions.AuthenticationFailed(msg)

        if not user.is_active:
            msg = _('Service account is inactive.')
            raise exceptions.AuthenticationFailed(msg)

        if not user.has_perm('users.use_rest_api'):
            msg = _('Service account is not permitted to use the REST API.')
            raise exceptions.AuthenticationFailed(msg)

        return (user, None)

    def authenticate(self, request: HttpRequest) -> tuple[TrustpointUser, None] | None:
        """Authenticate service account credentials from a standard HTTP Basic header."""
        auth_header = request.META.get('HTTP_AUTHORIZATION', '')

        if not auth_header or not auth_header.lower().startswith('basic '):
            return None

        client_id, secret = self._parse_basic_credentials(auth_header)
        return self._authenticate_credentials(request, client_id, secret)

    def authenticate_header(self, request: HttpRequest) -> str:  # noqa: ARG002
        """Return the standard WWW-Authenticate challenge for service-account API auth."""
        return 'Basic realm="api"'


class EntitledJWTAuthenticationScheme(OpenApiAuthenticationExtension):  # type: ignore[no-untyped-call]
    """Describe JWT bearer authentication in the generated OpenAPI schema."""

    target_class = 'users.api_auth.EntitledJWTAuthentication'
    name = 'jwtAuth'

    def get_security_definition(self, auto_schema: object) -> dict[str, str]:  # noqa: ARG002
        """Return the JWT security scheme."""
        return {'type': 'http', 'scheme': 'bearer', 'bearerFormat': 'JWT'}


class ServiceAccountAuthenticationScheme(OpenApiAuthenticationExtension):  # type: ignore[no-untyped-call]
    """Describe service-account Basic authentication in the generated OpenAPI schema."""

    target_class = 'users.api_auth.ServiceAccountAuthentication'
    name = 'serviceAccountBasicAuth'

    def get_security_definition(self, auto_schema: object) -> dict[str, str]:  # noqa: ARG002
        """Return the Basic security scheme."""
        return {'type': 'http', 'scheme': 'basic'}
