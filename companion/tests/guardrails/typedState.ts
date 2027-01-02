// An InvestigationState with EVERY field its TypeScript type declares, each string filled by the
// caller. Built from the type checker, so a field added tomorrow carries the text too.
import { join } from "node:path";
import ts from "typescript";

/** A name that holds an id, a time or a key the store reads: filled with a plain, valid value. */
const PLAIN: readonly (readonly [RegExp, (name: string) => string])[] = [
  [/^(relatedFindingIds|findingIds?)$/, () => "f1"],
  [/^(relatedIocs|iocIds?|relatedIocIds)$/, () => "i1"],
  [/^(relatedEventIds|eventIds?|supportingEventIds|citedEventIds)$/, () => "e1"],
  [/(^id$|Id$|Ids$|^hash$|[sS]ha256$|[sS]ha1$|^md5$)/, () => "x1"],
  [
    /(^timestamp$|At$|Time$|Seen$|^firstSeen$|^lastSeen$|^date$|^from$|^to$|^start$|^end$|^since$|^until$)/,
    () => "2026-05-14T12:00:00.000Z",
  ],
];

const SOURCE = join(import.meta.dirname, "..", "..", "src", "analysis", "stateTypes.ts");

type Build = (type: ts.Type, name: string, path: string, seen: readonly ts.Type[]) => unknown;

/** A value of any declared type, every optional field present and every free string from `text`. */
export function typedValue(checker: ts.TypeChecker, source: ts.Node, text: (path: string) => string): Build {
  const build: Build = (type, name, path, seen) => {
    if (type.isUnion()) {
      const parts = type.types.filter((t) => !(t.flags & (ts.TypeFlags.Undefined | ts.TypeFlags.Null)));
      // A branded or open union ("a" | "b" | string) takes the text; a closed one its first member.
      const open = parts.find((t) => t.flags & ts.TypeFlags.String);
      return build(open ?? parts[0], name, path, seen);
    }
    if (type.isStringLiteral()) return type.value;
    if (type.isNumberLiteral()) return type.value;
    if (type.flags & ts.TypeFlags.BooleanLike) return checker.typeToString(type) === "true";
    if (type.flags & ts.TypeFlags.NumberLike) return 1;
    if (type.flags & ts.TypeFlags.StringLike || (type.isIntersection() && type.flags))
      if (type.flags & ts.TypeFlags.StringLike || type.isIntersection()) {
        const stringy =
          type.flags & ts.TypeFlags.StringLike ||
          (type as ts.IntersectionType).types?.some((t: ts.Type) => t.flags & 4);
        if (stringy) return PLAIN.find(([re]) => re.test(name))?.[1](name) ?? text(path);
      }
    if (seen.includes(type) || seen.length > 7) return undefined;
    const inner = [...seen, type];
    const kind = type.getSymbol()?.getName() ?? "";
    if (/^(Readonly)?(Map|Set)$/.test(kind)) {
      const of = checker
        .getTypeArguments(type as ts.TypeReference)
        .map((t) => build(t, name, `${path}[]`, inner));
      if (of.some((v) => v === undefined)) return kind.endsWith("Map") ? new Map() : new Set();
      return kind.endsWith("Map") ? new Map([[of[0], of[1]]]) : new Set(of);
    }
    if (checker.isArrayType(type) || checker.isTupleType(type)) {
      const of = checker.getTypeArguments(type as ts.TypeReference)[0];
      const one = of ? build(of, name, `${path}[]`, inner) : undefined;
      return one === undefined ? [] : [one];
    }
    const out: Record<string, unknown> = {};
    for (const property of checker.getPropertiesOfType(type)) {
      const declared = checker.getTypeOfSymbolAtLocation(property, source);
      if (declared.getCallSignatures().length) continue;
      const value = build(declared, property.name, `${path}.${property.name}`, inner);
      if (value !== undefined) out[property.name] = value;
    }
    const index = checker.getIndexTypeOfType(type, ts.IndexKind.String);
    if (index && Object.keys(out).length === 0) {
      const value = build(index, name, `${path}.k`, inner);
      if (value !== undefined) out.k = value;
    }
    return out;
  };

  return build;
}

/** `text(path)` is asked for every free string, with the dotted path of the field it goes into. */
export function typedState(text: (path: string) => string): Record<string, unknown> {
  const program = ts.createProgram([SOURCE], {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    strict: true,
    skipLibCheck: true,
    noEmit: true,
  });
  const checker = program.getTypeChecker();
  const source = program.getSourceFiles().find((f) => f.fileName.endsWith("/analysis/stateTypes.ts"))!;
  const root = checker
    .getExportsOfModule(checker.getSymbolAtLocation(source)!)
    .find((s) => s.name === "InvestigationState")!;

  const build = typedValue(checker, source, text);

  const state = build(checker.getDeclaredTypeOfSymbol(root), "", "state", []) as Record<string, unknown>;
  const first = (key: string, id: string) => {
    for (const item of (state[key] as { id?: string }[] | undefined) ?? []) item.id = id;
  };
  first("findings", "f1");
  first("iocs", "i1");
  first("forensicTimeline", "e1");
  return state;
}
