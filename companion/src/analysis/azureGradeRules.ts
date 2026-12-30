// The grade of an Azure Activity Log operation, by its name. Read by cloudActivityImport.ts, which
// matches the lowercased operationName; the first matching line wins.

import { AZURE_RUN_COMMAND_RE } from "./azureComputeState.js";
import type { Severity } from "./stateTypes.js";

export type AzureRule = [RegExp, Severity, string[]];

// Azure operationName patterns ("Microsoft.X/resource/action").
export const AZURE_RULES: AzureRule[] = [
  [/authorization\/roleassignments\/write/, "High", ["T1098.003"]],
  [/authorization\/roledefinitions\/write/, "High", ["T1098.003"]],
  // Remote execution as a FAMILY (#931 item 7): the action form and the managed form
  // (`runCommands/write`, inline or URI-hosted scripts), on a VM or a scale-set instance. T1651 is
  // the precise technique (Cloud Administration Command); T1059 stays for existing expectations.
  // AZURE_RUN_COMMAND_RE (#1066) is the ONE shared source of this pattern — azureCompute.ts and
  // azureRemoteExecutionTarget (cloudActivityImport.ts) match against it too, so none of the three can drift.
  [AZURE_RUN_COMMAND_RE, "High", ["T1651", "T1059"]],
  [/(networksecuritygroups|securityrules).*\/write/, "Medium", ["T1562.007"]],
  // Only turns the service on in a subscription, like any other provider's registration (#4167).
  [/^microsoft\.keyvault\/register\/action$/, "Low", []],
  [/keyvault.*\/(accesspolicies\/write|write|action)/, "High", ["T1552"]],
  [/storageaccounts\/listkeys\/action/, "High", ["T1552.001"]],
  // A shared access signature opens the storage account like a key, but with a scope and an end time.
  [/storageaccounts\/list(?:account|service)sas\/action/, "Medium", ["T1552.001"]],
  // Both return a web app's secrets: the publishing profile, or its publishing credentials, app settings
  // and connection strings. Medium: a deployment pipeline and the portal make the same calls.
  [/microsoft\.web\/sites\/(?:slots\/)?(?:publishxml|config\/list)\/action/, "Medium", ["T1552.001"]],
  [/microsoft\.sql\/servers\/firewallrules\/write/, "Medium", ["T1562.007"]],
  [/diagnosticsettings\/(delete|write)/, "High", ["T1562.008"]],
  [/virtualmachines\/write/, "Medium", []],
  [/storageaccounts\/write/, "Medium", []],
  [/\/delete$/, "Medium", []],
];
