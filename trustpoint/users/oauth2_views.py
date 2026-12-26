# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""OAuth 2.0 token endpoint for service accounts and human users."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.contrib.auth import authenticate
from django.contrib.auth.models import update_last_login
from django.db import transaction
from django.utils.translation import gettext as _
from django.views.decorators.debug import sensitive_variables
from drf_spectacular.utils import OpenApiExample, extend_schema, extend_schema_view
from rest_framework import serializers, status
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied
from rest_framework.response import Response
from rest_framework_simplejwt.authentication import default_user_authentication_rule
from rest_framework_simplejwt.exceptions import InvalidToken, TokenError
from rest_framework_simplejwt.serializers import TokenObtainSerializer, TokenRefreshSerializer
from rest_framework_simplejwt.settings import api_settings
from rest_framework_simplejwt.token_blacklist.models import OutstandingToken
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.utils import datetime_from_epoch
from rest_framework_simplejwt.views import TokenObtainPairView

from management.models import PasswordPolicy
from workflows2.integrations.management import emit_login_failed, emit_login_succeeded

from . import oidc
from .api_auth import parse_basic_credentials, rest_token_version_matches
from .models import MAX_TOKEN_LENGTH, ServiceAccountCredential, TrustpointUser, UserOTPDevice
from .throttling import SafeScopedRateThrottle

if TYPE_CHECKING:
    from rest_framework.request import Request


def api_user_authentication_rule(user: TrustpointUser | None) -> bool:
    """Apply current account, REST entitlement and password policy to login and refresh."""
    if user is None or not default_user_authentication_rule(user):
        return False
    if not user.has_perm('users.use_rest_api'):
        msg = 'User is not permitted to use the REST API.'
        raise PermissionDenied(msg)
    if user.account_type == TrustpointUser.AccountType.HUMAN and not oidc.local_login_allowed(user):
        msg = 'Administrators must sign in with single sign-on.'
        raise AuthenticationFailed(msg, code='sso_required')
    if (
        user.account_type == TrustpointUser.AccountType.HUMAN
        and user.has_usable_password()
        and (user.must_change_password or user.password_is_expired())
    ):
        msg = 'Change your password in the web interface before requesting API tokens.'
        raise AuthenticationFailed(msg, code='password_change_required')
    return True


class TokenObtainRequestSerializer(serializers.Serializer[Any]):
    """Serializer for token request - supports both authentication methods."""

    username = serializers.CharField(required=False, help_text='Username (for human users)')
    password = serializers.CharField(required=False, help_text='Password (for human users)')
    otp = serializers.CharField(
        required=False,
        write_only=True,
        max_length=MAX_TOKEN_LENGTH,
        help_text='Authenticator or recovery code, required for human login when OTP is enabled.',
    )
    grant_type = serializers.CharField(
        required=False, help_text='Grant type (use "client_credentials" for service accounts)'
    )
    client_id = serializers.CharField(required=False, help_text='Client ID (for service accounts)')
    client_secret = serializers.CharField(required=False, help_text='Client secret (for service accounts)')


class TokenObtainResponseSerializer(serializers.Serializer[Any]):
    """Serializer for token response."""

    access = serializers.CharField(help_text='JWT access token')
    refresh = serializers.CharField(required=False, help_text='JWT refresh token (only for username/password)')
    token_type = serializers.CharField(required=False, help_text='Token type (only for service accounts)')
    expires_in = serializers.IntegerField(
        required=False, help_text='Token expiration in seconds (only for service accounts)'
    )


class HumanUserTokenObtainPairSerializer(TokenObtainSerializer):
    """Authenticate once and check API access and OTP before creating tokens."""

    otp = serializers.CharField(required=False, allow_blank=True, write_only=True, max_length=MAX_TOKEN_LENGTH)

    @sensitive_variables()
    def validate(self, attrs: dict[str, Any]) -> dict[str, str]:
        """Use the existing locked OTP verifier, retaining failed-attempt throttling."""
        super().validate(attrs)
        if self.user is None or self.user.account_type != TrustpointUser.AccountType.HUMAN:
            msg = 'Use the client_credentials grant for service accounts.'
            raise AuthenticationFailed(msg)
        if not self.user.has_perm('users.use_rest_api'):
            msg = 'User is not permitted to use the REST API.'
            raise PermissionDenied(msg)

        if PasswordPolicy.is_otp_required():
            otp = attrs.get('otp', '')
            with transaction.atomic():
                device = UserOTPDevice.objects.select_for_update().filter(user=self.user, confirmed=True).first()
                verified = device is not None and bool(otp) and device.verify_token(otp)
            # Raise after committing so invalid codes cannot roll back throttling.
            if not verified:
                emit_login_failed(
                    username=self.user.get_username(),
                    user=self.user,
                    request=self.context.get('request'),
                    method='api_token',
                )
            if device is None:
                msg = 'Set up OTP in the web interface before requesting API tokens.'
                raise AuthenticationFailed(msg, code='otp_not_configured')
            if not verified:
                msg = 'A valid authenticator code or unused recovery code is required.'
                raise AuthenticationFailed(msg, code='otp_invalid')

        refresh = RefreshToken.for_user(self.user)
        refresh['tp_api_token_version'] = self.user.api_token_version
        if api_settings.UPDATE_LAST_LOGIN:
            update_last_login(TrustpointUser, self.user)

        emit_login_succeeded(self.user, request=self.context.get('request'), method='api_token')
        return {'refresh': str(refresh), 'access': str(refresh.access_token)}


class RestTokenRefreshSerializer(TokenRefreshSerializer):
    """Refuse MCP refresh tokens at the REST refresh endpoint."""

    def validate(self, attrs: dict[str, Any]) -> dict[str, str]:
        """Keep MCP refresh tokens bound to the MCP resource and read-only tools."""
        try:
            refresh = RefreshToken(attrs['refresh'])
        except TokenError:
            # Let the parent produce its normal invalid-token response.
            return super().validate(attrs)
        if refresh.get('tp_mcp_epoch') is not None:
            raise InvalidToken(_('MCP refresh tokens cannot be used for the REST API.'))
        user_id = refresh.get(api_settings.USER_ID_CLAIM)
        user = TrustpointUser.objects.filter(pk=user_id).only('api_token_version').first() if user_id else None
        if user is None or not rest_token_version_matches(user, refresh):
            raise InvalidToken(_('This refresh token was revoked. Sign in again.'))
        if api_settings.ROTATE_REFRESH_TOKENS and api_settings.BLACKLIST_AFTER_ROTATION:
            jti = refresh[api_settings.JTI_CLAIM]
            outstanding, _created = OutstandingToken.objects.get_or_create(
                jti=jti,
                defaults={
                    'user_id': user.pk,
                    'token': attrs['refresh'],
                    'created_at': refresh.current_time,
                    'expires_at': datetime_from_epoch(refresh['exp']),
                },
            )
            with transaction.atomic():
                # Take a writer lock before rechecking the blacklist, including on SQLite.
                OutstandingToken.objects.filter(pk=outstanding.pk).update(jti=jti)
                return super().validate(attrs)
        return super().validate(attrs)


@extend_schema_view(
    post=extend_schema(
        tags=['auth'],
        summary='Obtain JWT access token',
        request=TokenObtainRequestSerializer,
        responses={200: TokenObtainResponseSerializer},
        description=(
            'Obtain a JWT access token for API authentication. '
            'Supports two authentication methods:\n\n'
            '1. **Human Users**: Use username and password, plus otp when required by policy, '
            'to get access and refresh tokens. Enroll an authenticator through the web UI first.\n'
            '2. **Service Accounts**: Use OAuth 2.0 client credentials grant to get an access token.'
        ),
        examples=[
            OpenApiExample(
                'Human User Authentication',
                value={
                    'username': 'admin',
                    'password': 'your_password',
                    'otp': '012345',
                },
                request_only=True,
                description='Human login; omit otp when the global OTP requirement is disabled.',
            ),
            OpenApiExample(
                'Service Account Authentication',
                value={
                    'grant_type': 'client_credentials',
                    'client_id': 'sa_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
                    'client_secret': 'your_64_character_secret_key_here_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
                },
                request_only=True,
                description='Authenticate using OAuth 2.0 client credentials (for service accounts)',
            ),
            OpenApiExample(
                'Human User Token Response',
                value={
                    'access': 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
                    'refresh': 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
                },
                response_only=True,
                status_codes=['200'],
                description='Response for username/password authentication',
            ),
            OpenApiExample(
                'Service Account Token Response',
                value={
                    'access': 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
                    'token_type': 'Bearer',
                    'expires_in': 300,
                },
                response_only=True,
                status_codes=['200'],
                description='Response for OAuth 2.0 client credentials authentication',
            ),
        ],
    )
)
class ServiceAccountTokenObtainPairView(TokenObtainPairView):
    """Token endpoint that supports both human users and service accounts.

    Supports two authentication methods:

    1. Human users (username/password):
        POST /api/token/
        {
            "username": "user",
            "password": "pass"
        }

    Returns:
        {
            "access": "...",
            "refresh": "..."
        }

    2. Service accounts (OAuth 2.0 client credentials):
        POST /api/token/
        {
            "grant_type": "client_credentials",
            "client_id": "sa_...",
            "client_secret": "..."
        }

    Returns:
        {
            "access": "...",
            "token_type": "Bearer",
            "expires_in": 300
        }
    """

    serializer_class = HumanUserTokenObtainPairSerializer
    throttle_classes = (SafeScopedRateThrottle,)
    throttle_scope = 'token'

    def post(  # noqa: C901, PLR0911, PLR0912 - OAuth request validation has explicit error responses
        self, request: Request, *args: tuple[Any, ...], **kwargs: dict[str, Any]
    ) -> Response:
        """Handle token request for both human users and service accounts."""
        data = request.data
        if not isinstance(data, dict):
            return self._oauth_error(
                'invalid_request',
                'Request body must be a JSON object.',
                status.HTTP_400_BAD_REQUEST,
            )

        grant_type = data.get('grant_type')
        if grant_type is not None and not isinstance(grant_type, str):
            return self._oauth_error(
                'invalid_request',
                'grant_type must be a string.',
                status.HTTP_400_BAD_REQUEST,
            )
        if any(not isinstance(data.get(field, ''), str) for field in ('client_id', 'client_secret')):
            return self._oauth_error(
                'invalid_request',
                'Client credentials must be strings.',
                status.HTTP_400_BAD_REQUEST,
            )
        client_id = (data.get('client_id') or '').strip()
        client_secret = (data.get('client_secret') or '').strip()
        resource = data.get('resource', '')
        if not isinstance(resource, str):
            return self._oauth_error('invalid_target', 'resource must be a string.', status.HTTP_400_BAD_REQUEST)
        resource = resource.strip().rstrip('/')
        scope = data.get('scope', '')
        if not isinstance(scope, str):
            return self._oauth_error('invalid_scope', 'scope must be a string.', status.HTTP_400_BAD_REQUEST)
        if scope.strip():
            return self._oauth_error(
                'invalid_scope',
                'No OAuth scopes are supported; permissions come from the service account role.',
                status.HTTP_400_BAD_REQUEST,
            )
        accepted_resource = str(getattr(settings, 'TRUSTPOINT_MCP_RESOURCE_URL', '')).rstrip('/')
        if resource and (not accepted_resource or resource != accepted_resource):
            return self._oauth_error(
                'invalid_target',
                'The requested resource is not available to this client.',
                status.HTTP_400_BAD_REQUEST,
            )
        if resource and grant_type not in {'client_credentials', 'authorization_code', 'refresh_token'}:
            return self._oauth_error(
                'invalid_request',
                'resource is not supported for this grant type.',
                status.HTTP_400_BAD_REQUEST,
            )

        is_form_request = (request.content_type or '').split(';', 1)[0].strip().lower() == (
            'application/x-www-form-urlencoded'
        )
        standard_oauth = bool(is_form_request or resource)

        if grant_type in {'authorization_code', 'refresh_token'}:
            return self._handle_mcp_oauth(request, grant_type, resource=resource)

        if grant_type == 'client_credentials':
            if not client_id or not client_secret:
                credentials = parse_basic_credentials(request.META.get('HTTP_AUTHORIZATION', ''))
                if credentials is not None:
                    client_id, client_secret = credentials
            if not client_id or not client_secret:
                return self._oauth_error(
                    'invalid_request',
                    'client_id and client_secret are required for client_credentials',
                    status.HTTP_400_BAD_REQUEST,
                )
            return self._handle_service_account(
                request,
                client_id,
                client_secret,
                resource=resource,
                standard_oauth=standard_oauth,
            )

        return super().post(request, *args, **kwargs)

    @staticmethod
    def _oauth_error(error: str, description: str, http_status: int) -> Response:
        """Return a standards-shaped OAuth error with cache prevention."""
        response = Response({'error': error, 'error_description': description}, status=http_status)
        response['Cache-Control'] = 'no-store'
        response['Pragma'] = 'no-cache'
        if error == 'invalid_client':
            response['WWW-Authenticate'] = 'Basic realm="token"'
        return response

    def _handle_mcp_oauth(self, request: Request, grant_type: str, *, resource: str = '') -> Response:
        """Handle the interactive MCP grants implemented by the mcp_api app."""
        from mcp_api.oauth import (  # noqa: PLC0415 - keeps the users app independent of MCP modules
            OAuthError,
            exchange_authorization_code,
            refresh_access_token,
        )

        data = request.data
        if not isinstance(data, dict):
            return self._oauth_error(
                'invalid_request',
                'Request body must be a JSON object.',
                status.HTTP_400_BAD_REQUEST,
            )
        try:
            if grant_type == 'authorization_code':
                body = exchange_authorization_code(
                    code=data.get('code'),
                    client_id=data.get('client_id') or self._basic_client_id(request),
                    redirect_uri=data.get('redirect_uri'),
                    code_verifier=data.get('code_verifier'),
                    resource=resource,
                )
            else:
                body = refresh_access_token(refresh_token=data.get('refresh_token'))
        except OAuthError as exception:
            return self._oauth_error(exception.code, exception.description, exception.status)
        response = Response(body, status=status.HTTP_200_OK)
        response['Cache-Control'] = 'no-store'
        response['Pragma'] = 'no-cache'
        return response

    @staticmethod
    def _basic_client_id(request: Request) -> str:
        """Read the client_id from an HTTP Basic header, if present."""
        credentials = parse_basic_credentials(request.META.get('HTTP_AUTHORIZATION', ''))
        return credentials[0] if credentials is not None else ''

    def _handle_service_account(  # noqa: C901, PLR0911 - explicit OAuth error responses
        self,
        request: Request,
        client_id: str,
        client_secret: str,
        *,
        resource: str = '',
        standard_oauth: bool = False,
    ) -> Response:
        """Handle OAuth 2.0 client credentials grant for service accounts."""
        if resource:
            from mcp_api.config import mcp_enabled  # noqa: PLC0415 - keeps the users app independent of MCP modules

            if not mcp_enabled():
                return self._oauth_error(
                    'temporarily_unavailable',
                    'The MCP server is disabled.',
                    status.HTTP_503_SERVICE_UNAVAILABLE,
                )
        user = authenticate(request=request, client_id=client_id, secret=client_secret)

        if user is None:
            return self._oauth_error('invalid_client', 'Invalid client credentials', status.HTTP_401_UNAUTHORIZED)

        if user.account_type != TrustpointUser.AccountType.SERVICE:
            return self._oauth_error(
                'invalid_client',
                'These credentials are for service accounts only',
                status.HTTP_401_UNAUTHORIZED,
            )

        if not user.is_active:
            return self._oauth_error('invalid_client', 'Service account is inactive', status.HTTP_401_UNAUTHORIZED)

        if resource:
            if not user.has_perm('users.access_mcp'):
                return self._oauth_error(
                    'invalid_client',
                    'Service account is not authorized for MCP',
                    status.HTTP_401_UNAUTHORIZED,
                )
        elif not user.has_perm('users.use_rest_api'):
            return self._oauth_error(
                'invalid_client',
                'Service account is not permitted to use the REST API',
                status.HTTP_401_UNAUTHORIZED,
            )

        credential = ServiceAccountCredential.objects.filter(
            client_id=client_id,
            service_account=user,
            is_active=True,
        ).first()
        if credential is None:
            return self._oauth_error('invalid_client', 'Invalid client credentials', status.HTTP_401_UNAUTHORIZED)

        refresh = RefreshToken.for_user(user)
        refresh['tp_api_token_version'] = user.api_token_version
        access_token = refresh.access_token
        # Bind the token to the credential that authenticated this request so
        # disabling or rotating the secret takes effect immediately.
        access_token['svc_client_id'] = client_id
        access_token['svc_credential_fingerprint'] = credential.fingerprint()
        access_token['iss'] = str(getattr(settings, 'TRUSTPOINT_OAUTH_ISSUER', '')).rstrip('/')
        if resource:
            access_token['aud'] = resource
            access_token['tp_resource'] = resource
            access_token['tp_resource_type'] = 'mcp'
        expires_in = int(access_token.lifetime.total_seconds())

        if standard_oauth or resource:
            body = {
                'access_token': str(access_token),
                'token_type': 'Bearer',
                'expires_in': expires_in,
            }
        else:
            body = {
                'access': str(access_token),
                'token_type': 'Bearer',
                'expires_in': expires_in,
            }
        response = Response(body, status=status.HTTP_200_OK)
        response['Cache-Control'] = 'no-store'
        response['Pragma'] = 'no-cache'
        return response
