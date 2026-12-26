// Which Microsoft Graph application permissions suffice for a directory operation: the literal table the
// privilege path (entraPrivilegePath.ts) reads an action against.

/**
 * The Microsoft Graph application permissions that SUFFICE for an operation: alternatives, each a
 * conjunction (Graph's own contracts — an owner write needs Directory.Read.All beside the
 * application permission). An operation this table does not name is unmapped; a tier-0 directory
 * role suffices for any directory operation.
 */
export const OPERATION_PERMISSIONS: ReadonlyMap<string, readonly (readonly string[])[]> = new Map([
  ["add member to role", [["RoleManagement.ReadWrite.Directory"]]],
  ["add eligible member to role", [["RoleManagement.ReadWrite.Directory"]]],
  ["add app role assignment to service principal", [["AppRoleAssignment.ReadWrite.All"]]],
  ["add delegated permission grant", [["DelegatedPermissionGrant.ReadWrite.All"]]],
  ["add service principal credentials", [["Application.ReadWrite.All"], ["Application.ReadWrite.OwnedBy"]]],
  [
    "update application - certificates and secrets management",
    [["Application.ReadWrite.All"], ["Application.ReadWrite.OwnedBy"]],
  ],
  [
    "add owner to application",
    [
      ["Application.ReadWrite.All", "Directory.Read.All"],
      ["Application.ReadWrite.OwnedBy", "Directory.Read.All"],
    ],
  ],
  [
    "add owner to service principal",
    [
      ["Application.ReadWrite.All", "Directory.Read.All"],
      ["Application.ReadWrite.OwnedBy", "Directory.Read.All"],
    ],
  ],
  ["add user", [["User.ReadWrite.All"]]],
  ["update user", [["User.ReadWrite.All"]]],
  ["reset user password", [["User.ReadWrite.All"], ["User-PasswordProfile.ReadWrite.All"]]],
  ["change user password", [["User.ReadWrite.All"], ["User-PasswordProfile.ReadWrite.All"]]],
]);
