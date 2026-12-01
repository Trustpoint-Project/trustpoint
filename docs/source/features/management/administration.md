# Users, Roles, and Organizations

Trustpoint separates human users, their roles, and the organization data used in
certificates.

## Users

Access: **Management > User Management**

Administrators can create, configure, and delete users and can change a user's
role, password, or OTP enrollment. The last remaining admin cannot be deleted or
moved to another role.

Users can be human accounts or service accounts. Service accounts are intended for
API access only and are blocked from browser login. See
[Service Accounts](../apis/service_accounts.md).

The API exposes user CRUD under `/api/users/`. It requires superuser access; update
and delete actions additionally require the `manage_users` permission.

## Roles

Access: **Management > Role Management**

A role is a named permission set. Trustpoint ships built-in roles whose permissions
are fixed. Administrators can create custom roles and select their permissions.

A role cannot be deleted while users are assigned to it. Built-in roles cannot be
modified or deleted.

The API exposes roles under `/api/roles/`. `GET /api/roles/available-permissions/`
lists the permissions that can be assigned to a custom role.

## Organizations

Access: **Management > Organization**

An organization stores the subject attributes used by certificate profiles:

- organization name (`O`)
- organizational unit (`OU`)
- country (`C`)
- state or province (`ST`)
- locality (`L`)

Assign an organization to a domain. Certificate profile templates can then use the
`{{ domain.organization }}`, `{{ domain.organization_unit }}`,
`{{ domain.country }}`, `{{ domain.state }}`, and `{{ domain.locality }}`
variables. Organizations are managed in the web UI; there is no organization API.
