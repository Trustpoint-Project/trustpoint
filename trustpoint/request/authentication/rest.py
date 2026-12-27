# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Provides the 'RestAuthentication' class using the Composite pattern for modular REST authentication."""

from request.request_context import BaseRequestContext, RestBaseRequestContext, RestCertificateRequestContext

from .base import (
    ClientCertificateAuthentication,
    CompositeAuthentication,
    DevicePasswordAuthentication,
    ReenrollmentAuthentication,
    update_device_ip_from_request,
)


class RestReenrollmentAuthentication(ReenrollmentAuthentication):
    """Authenticate an existing application credential only for explicit re-enrollment.

    Initial enrollment must present a domain credential. Otherwise an application
    certificate could obtain the domain-credential profile and become enrollment
    authority for the device.
    """

    def authenticate(self, context: BaseRequestContext) -> None:
        """Require an existing credential certificate for re-enrollment."""
        if context.operation != 'reenroll':
            return
        if not isinstance(context, RestCertificateRequestContext):
            msg = 'REST reenrollment authentication requires a RestCertificateRequestContext.'
            raise TypeError(msg)
        if not context.client_certificate:
            msg = 'Client certificate is required for reenrollment.'
            raise ValueError(msg)
        super().authenticate(context)


class RestUsernamePasswordAuthentication(DevicePasswordAuthentication):
    """Handles authentication via username/password credentials for REST requests."""

    def authenticate(self, context: BaseRequestContext) -> None:
        """Authenticate using username and password from the context."""
        if not isinstance(context, RestBaseRequestContext):
            exc_msg = 'RestUsernamePasswordAuthentication requires a RestBaseRequestContext.'
            raise TypeError(exc_msg)

        if not (context.rest_username and context.rest_password):
            return

        username = context.rest_username
        password = context.rest_password

        try:
            self._authenticate_credentials(context, username, password)

        except ValueError:
            raise
        except Exception as e:
            self.logger.exception('REST authentication error for user %s', username)
            error_message = 'Authentication failed: Invalid username or password.'
            raise ValueError(error_message) from e


class RestAuthentication(CompositeAuthentication):
    """Composite authenticator specifically for REST requests."""

    def __init__(self) -> None:
        """Initialize the REST authenticator with a set of authentication methods."""
        super().__init__()
        self.add(RestReenrollmentAuthentication())
        self.add(RestUsernamePasswordAuthentication())
        self.add(ClientCertificateAuthentication())

    def authenticate(self, context: BaseRequestContext) -> None:
        """Keep re-enrollment on the existing-certificate path without fallback."""
        if context.operation != 'reenroll':
            super().authenticate(context)
            return
        RestReenrollmentAuthentication().authenticate(context)
        update_device_ip_from_request(context)
