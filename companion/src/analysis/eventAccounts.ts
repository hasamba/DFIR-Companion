// The accounts one forensic event names, memoized per event object (#3664).
//
// The asset graph, host ranking, the cockpit story and the swimlane each run extractAccounts over
// every event's description, and the playbook derive alone ran it three times over one state. The
// memo is keyed on the event OBJECT (a WeakMap, so an entry dies with its state and needs no release
// rule) and a hit counts only while the stored description is the very same string, so a replaced
// or edited description is read again and never answered from an older reading. A different event
// object with the same text is a different key: it is read on its own.
//
// The array handed back is shared by every caller that asks about the same event, so it is frozen:
// callers iterate it or read [0], and none may modify it.

import { extractAccounts } from "./accountExtract.js";
import type { ForensicEvent } from "./stateTypes.js";

interface Memo {
  readonly description: string;
  readonly accounts: readonly string[];
}

const memo = new WeakMap<object, Memo>();

/** extractAccounts(e.description ?? ""), read once per event object and description. */
export function eventAccounts(e: Pick<ForensicEvent, "description">): readonly string[] {
  const description = e.description ?? "";
  const hit = memo.get(e);
  if (hit && hit.description === description) return hit.accounts;
  const accounts = Object.freeze(extractAccounts(description));
  memo.set(e, { description, accounts });
  return accounts;
}
