# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Contains some global views that are not specific to a single app.

This module contains some general redirect and error views (e.g. 404) as well as specific mixins and view classes
which can be used within the apps.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Protocol

from django import forms as dj_forms
from django.conf import settings
from django.contrib import messages
from django.core.exceptions import FieldError, ImproperlyConfigured, PermissionDenied
from django.db import models
from django.http import Http404, HttpResponse, HttpResponseBase, HttpResponseRedirect
from django.shortcuts import get_object_or_404, redirect
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext_lazy as _
from django.views.generic.base import RedirectView
from django.views.generic.edit import FormMixin
from django.views.generic.list import BaseListView, ListView, MultipleObjectTemplateResponseMixin

from trustpoint.logger import LoggerMixin

if TYPE_CHECKING:
    from collections.abc import Callable

    from django.http import HttpRequest
    from django_stubs_ext import StrPromise


def safe_next_url(request: HttpRequest, default: str = '', *, param: str = 'next') -> str:
    """Return a validated same-origin return URL from ``param``, otherwise ``default``."""
    target = request.POST.get(param) or request.GET.get(param) or ''
    if not target.startswith('/') or target.startswith('//') or '\\' in target:
        return default
    if not url_has_allowed_host_and_scheme(
        target, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return default
    return target


class SuperuserRequiredMixin:
    """Mixin that restricts access to superusers only.

    Unauthenticated requests are redirected to the login page.
    Authenticated non-superusers receive an error message and are
    redirected to the management index.
    """

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseBase:
        """Check superuser status before dispatching the request.

        Args:
            request: The HTTP request object.
            *args: Additional positional arguments.
            **kwargs: Additional keyword arguments.

        Returns:
            The normal view response, or a redirect if access is denied.
        """
        if not request.user.is_authenticated:
            return redirect(f'{settings.LOGIN_URL}?next={request.path}')
        if not request.user.is_superuser:
            messages.error(request, _('You do not have permission to access this page.'))
            return redirect('management:index')
        return super().dispatch(request, *args, **kwargs)  # type: ignore[misc, no-any-return]


class UserPermissionRequiredMixin:
    """Mixin that restricts access to user with required permissions only.

    Unauthenticated requests are redirected to the login page.
    Authenticated non-superusers without required permissions are
    redirected to the 403 page.
    """

    permission_required: str | None = None
    request: HttpRequest

    def has_permission(self) -> bool:
        """Verify user permission."""
        if self.permission_required is None:
            return True
        return bool(self.request.user.has_perm(self.permission_required))

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseBase:
        """Check user permission before dispatching the request.

        Args:
            request: The HTTP request object.
            *args: Additional positional arguments.
            **kwargs: Additional keyword arguments.

        Returns:
            The normal view response, or a redirect if access is denied.
        """
        if not self.has_permission():
            if not request.user.is_authenticated:
                return redirect(f'{settings.LOGIN_URL}?next={request.path}')
            raise PermissionDenied
        return super().dispatch(request, *args, **kwargs)  # type: ignore[misc, no-any-return]


class IndexView(RedirectView):
    """View that redirects to the index home page."""

    permanent: bool = False
    pattern_name: str = 'home:overview'


class ListInDetailView(ListView[Any]):
    """Helper view that combines a DetailView and a ListView.

    This is useful for displaying a list within a DetailView.
    Note that 'model' and 'context_object_name' refer to the ListView.
    Use 'detail_model' and 'detail_context_object_name' for the DetailView.
    """

    detail_context_object_name = 'object'
    detail_model: type[models.Model]

    def get(self, *args: Any, **kwargs: Any) -> HttpResponse:
        """Handle GET requests."""
        self.object = self.get_object()
        return super().get(*args, **kwargs)

    def get_queryset_for_object(self) -> models.QuerySet[Any, Any]:
        """Get the queryset for the detail object."""
        return self.detail_model.objects.all()  # type: ignore[attr-defined, no-any-return]

    def get_object(self) -> models.Model:
        """Get the detail object from the URL pk parameter."""
        queryset = self.get_queryset_for_object()
        pk = self.kwargs.get('pk')
        if pk is None:
            exc_msg = 'detail object pk expected in url'
            raise AttributeError(exc_msg)
        return get_object_or_404(queryset, pk=pk)  # type: ignore[no-any-return]

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the detail object to the context."""
        context = super().get_context_data(**kwargs)
        context[self.detail_context_object_name] = self.object
        return context


class SupportsGetContextData(Protocol):
    """For typing to provide super().get_context_data()."""

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Get the context data."""
        ...


class ParentSupportsGetContextData(SupportsGetContextData, Protocol):
    """For typing to provide super().get_context_data()."""


def safe_sort_param(
    model: type[models.Model],
    value: str,
    *,
    default: str,
    allowed_relations: frozenset[str] = frozenset(),
    allowed_fields: frozenset[str] = frozenset(),
) -> str:
    """Return the requested sort only when it is a local field, annotation, or allowlisted relation."""
    name = value.lstrip('-')
    if not name:
        return default
    if name in allowed_fields:
        return value
    if '__' in name:
        return value if name in allowed_relations else default
    try:
        model._meta.get_field(name)  # noqa: SLF001 - Django model metadata is a supported public API.
    except FieldError:
        return default
    return value


class SortableTableMixin[T: models.Model]:
    """Adds utility for sorting a ListView query by URL parameters.

    default_sort_param must be set in the view to specify default sorting order.
    Relation paths are only allowed when the view lists them in ``allowed_sort_relations``.
    """

    default_sort_param: str
    allowed_sort_relations: frozenset[str] = frozenset()
    request: HttpRequest
    model: type[T]
    queryset: models.QuerySet[Any, Any] | None

    def get_queryset(self) -> models.QuerySet[Any, Any]:
        """Get the queryset and apply sorting based on URL parameters."""
        if hasattr(self, 'queryset') and self.queryset is not None:
            queryset = self.queryset
        else:
            queryset = self.model.objects.all()  # type: ignore[attr-defined]

        sort_param = safe_sort_param(
            self.model,
            self.request.GET.get('sort', self.default_sort_param),
            default=self.default_sort_param,
            allowed_relations=self.allowed_sort_relations,
        )
        try:
            if hasattr(self.model, 'is_active'):
                return queryset.order_by('-is_active', sort_param)
            return queryset.order_by(sort_param)
        except FieldError:
            # An unknown ?sort= value must fall back to the default, not return a 500.
            if hasattr(self.model, 'is_active'):
                return queryset.order_by('-is_active', self.default_sort_param)
            return queryset.order_by(self.default_sort_param)

    def get_context_data(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Add sorting information to the context."""
        # Ensure object_list is passed to super() if not already in kwargs
        # This is needed for proper ListView functionality
        if 'object_list' not in kwargs and hasattr(self, 'object_list'):
            kwargs['object_list'] = self.object_list

        context = super().get_context_data(*args, **kwargs)  # type: ignore[misc]

        # Defensive: ensure context is never None
        if context is None:
            context = {}

        # Get current sorting column
        sort_param = self.request.GET.get('sort', self.default_sort_param)

        # Pass sorting details to the template
        context['current_sort'] = sort_param
        return context  # type: ignore[no-any-return]


class SortableTableFromListMixin:
    """Adds utility for sorting a ListView query by URL parameters.

    default_sort_param must be set in the view to specify default sorting order.
    Use instead of SortableTableMixin when you have a list of dicts instead of a Django queryset.
    """

    default_sort_param: str
    request: HttpRequest
    model: type[models.Model]
    queryset: list[dict[str, str]] | None

    @staticmethod
    def _sort_list_of_dicts(list_of_dicts: list[dict[str, Any]], sort_param: str) -> list[dict[str, Any]]:
        """Sorts a list of dictionaries by the given sort parameter.

        Args:
            list_of_dicts: List of dictionaries to sort.
            sort_param: The parameter to sort by. Prefix with '-' for descending order.

        Returns:
            The sorted list of dictionaries.
        """
        key = sort_param.lstrip('-')
        if list_of_dicts and key not in list_of_dicts[0]:
            return list(list_of_dicts)
        present = [item for item in list_of_dicts if item.get(key) is not None]
        missing = [item for item in list_of_dicts if item.get(key) is None]
        present.sort(key=lambda x: x[key], reverse=sort_param.startswith('-'))
        return present + missing

    def get_queryset(self) -> list[dict[str, str]]:
        """Get the queryset and apply sorting based on URL parameters."""
        if hasattr(self, 'queryset') and self.queryset is not None:
            queryset = self.queryset
        else:
            queryset = self.model.objects.all()  # type: ignore[attr-defined]

        # Get sort parameter (e.g., "name" or "-name")
        sort_param = self.request.GET.get('sort', self.default_sort_param)
        return self._sort_list_of_dicts(queryset, sort_param)

    def get_context_data(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Add sorting information to the context."""
        context = super().get_context_data(*args, **kwargs)  # type: ignore[misc]

        # Get current sorting column
        sort_param = self.request.GET.get('sort', self.default_sort_param)

        # Pass sorting details to the template
        context['current_sort'] = sort_param
        return context  # type: ignore[no-any-return]


class ContextDataMixin:
    """Mixin to add context data from attributes prefixed with 'context_'."""

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Adds attributes prefixed with context_ to the context_data if it does not exist.

        Note:
            If another succeeding class in the MRO has another get_context_data method,
            this method will be called after setting the attributes to the context_data.

        Example:
            Lets consider context_page_category.
            Then the attribute page_category with the value of context_page_category is
            added to the context_data if page_category does not already exist in the context_data.

        Example:
            The following Mixin will add 'page_category': 'pki', and 'page_name': 'endpoint_profiles'
             to the context data.

            class EndpointProfilesExtraContextMixin(ContextDataMixin):
                \"\"\"Mixin which adds context_data for the PKI -> Endpoint Profiles pages.\"\"\"

                context_page_category = 'pki'
                context_page_name = 'endpoint_profiles'
        """
        prefix = 'context_'
        for attr in dir(self):
            if attr.startswith(prefix) and len(attr) > len(prefix):
                kwargs.setdefault(attr[len(prefix) :], getattr(self, attr))

        super_get_context_method = getattr(super(), 'get_context_data', None)
        if super_get_context_method is None:
            return kwargs
        return super_get_context_method(**kwargs)  # type: ignore[no-any-return]


class BaseBulkDeleteView(FormMixin[dj_forms.Form], BaseListView[Any]):
    """Base view for bulk deletion of objects."""

    queryset: Any
    get_queryset: Callable[..., models.QuerySet[Any, Any]]
    success_url: str | StrPromise | None = None

    form_class = dj_forms.Form

    def post(self, *_args: tuple[Any], **_kwargs: dict[str, Any]) -> HttpResponse:
        """Handles POST requests to the BulkDeleteView."""
        self.queryset = self.get_queryset()
        form = self.get_form()
        if form.is_valid():
            return self.form_valid(form)
        return self.form_invalid(form)

    def form_valid(self, _form: dj_forms.Form) -> HttpResponse:
        """Delete the selected objects on valid form."""
        success_url = self.get_success_url()
        self.queryset.delete()
        return HttpResponseRedirect(success_url)

    def get_success_url(self) -> str:
        """Returns the URL to redirect to after a successful deletion."""
        if self.success_url:
            return self.success_url  # type: ignore[return-value]

        exc_msg = 'No URL to redirect to. Provide a success_url.'
        raise ImproperlyConfigured(exc_msg)


class PrimaryKeyListFromPrimaryKeyString:
    """Utility class to parse primary keys from a URL string."""

    @staticmethod
    def get_pks_as_list(pks: str) -> list[str]:
        """Parse a slash-separated list of primary keys from a URL string."""
        if pks:
            pks_list = pks.split('/')

            # removing possible trailing empty string
            if pks_list[-1] == '':
                del pks_list[-1]

            if len(pks_list) != len(set(pks_list)):
                err_msg = 'Duplicates in query primary key list found.'
                raise Http404(err_msg)

            return pks_list

        return []


class PrimaryKeyQuerysetFromUrlMixin(PrimaryKeyListFromPrimaryKeyString):
    """Mixin to retrieve a queryset based on primary keys provided in the URL."""

    kwargs: dict[str, Any]
    model: type[models.Model]
    queryset: models.QuerySet[Any, Any] | None

    def get_pks_path(self) -> str:
        """Retrieve the primary key path from the URL parameters."""
        pks = self.kwargs.get('pks')
        return str(pks) if pks is not None else ''

    def get_queryset(self) -> models.QuerySet[Any, Any]:
        """Retrieve a queryset based on primary keys provided in the URL."""
        if self.queryset:
            return self.queryset

        pks = self.get_pks_as_list(self.get_pks_path())
        if not pks:
            return self.model.objects.all()  # type: ignore[attr-defined, no-any-return]
        queryset = self.model.objects.filter(pk__in=pks)  # type: ignore[attr-defined]

        if len(pks) != len(queryset):
            queryset = self.model.objects.none()  # type: ignore[attr-defined]

        self.queryset = queryset
        return queryset  # type: ignore[no-any-return]


class BulkDeleteView(MultipleObjectTemplateResponseMixin, PrimaryKeyQuerysetFromUrlMixin, BaseBulkDeleteView):
    """View for bulk deletion of objects."""

    model: type[models.Model]

    def get_queryset(self) -> models.QuerySet[Any, Any]:
        """Return queryset for bulk delete. If no pks provided, return empty queryset."""
        if not self.get_pks_path():
            return self.model.objects.none()  # type: ignore[attr-defined, no-any-return]
        return super().get_queryset()


THRESHOLD_LOGGER_HTTP_STATUS: int = 400


class LoggedHttpResponse(HttpResponse, LoggerMixin):
    """Custom HttpResponse that logs and prints error messages automatically."""

    def __init__(self, content: str | bytes = b'', status: int | None = None, *args: Any, **kwargs: Any) -> None:
        """Initialize the LoggedHttpResponse instance.

        Args:
            content (Any): The content of the response.
            status (Optional[int], optional): The HTTP status code of the response. Defaults to None.
            *args (Any): Additional positional arguments passed to HttpResponse.
            **kwargs (Any): Additional keyword arguments passed to HttpResponse.
        """
        if status and status >= THRESHOLD_LOGGER_HTTP_STATUS:
            if isinstance(content, bytes):
                content = content.decode('utf-8')
            self.logger.error('ERROR (%s): %s', status, content)
        else:
            self.logger.info('SUCCESS (%s)', status)

        super().__init__(content, *args, status=status, **kwargs)
