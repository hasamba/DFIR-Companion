// A value with every field of a TypeScript type filled, optional ones too, built by the type checker.
// A round trip over it covers a field the day it is declared.
import ts from "typescript";

const AT = "2026-05-14T10:00:00.000Z";
const MAX_DEPTH = 8;

export function filledValue(root: string, file: string, typeName: string): unknown {
  const config = ts.getParsedCommandLineOfConfigFile(`${root}/tsconfig.json`, undefined, {
    ...ts.sys,
    onUnRecoverableConfigFileDiagnostic: () => undefined,
  });
  if (!config) throw new Error("tsconfig.json did not parse");
  const program = ts.createProgram([`${root}/${file}`], config.options);
  const checker = program.getTypeChecker();
  const source = program.getSourceFile(`${root}/${file}`);
  const declared = source?.statements.find(
    (s): s is ts.InterfaceDeclaration => ts.isInterfaceDeclaration(s) && s.name.text === typeName,
  );
  if (!declared) throw new Error(`${typeName} is not an interface of ${file}`);

  const text = (name: string): string => (/(At|Seen|timestamp|Time|Date)$/.test(name) ? AT : `x-${name}`);

  function build(type: ts.Type, name: string, depth: number): unknown {
    const flags = type.getFlags();
    if (type.isUnion()) {
      const parts = type.types.filter((t) => !(t.getFlags() & (ts.TypeFlags.Undefined | ts.TypeFlags.Null)));
      return parts.length ? build(parts[0], name, depth) : null;
    }
    if (type.isStringLiteral() || type.isNumberLiteral()) return type.value;
    if (flags & ts.TypeFlags.BooleanLiteral) return checker.typeToString(type) === "true";
    if (flags & ts.TypeFlags.String) return text(name);
    if (flags & ts.TypeFlags.Number) return 7;
    if (flags & ts.TypeFlags.Boolean) return true;
    if (depth > MAX_DEPTH) return checker.isArrayType(type) ? [] : {};
    if (checker.isArrayType(type) || checker.isTupleType(type))
      return checker
        .getTypeArguments(type as ts.TypeReference)
        .slice(0, checker.isTupleType(type) ? undefined : 1)
        .map((item) => build(item, name, depth + 1));
    const record = type.getStringIndexType();
    const props = type.getProperties();
    if (record && !props.length) return { [`x-${name}`]: build(record, name, depth + 1) };
    return Object.fromEntries(
      props.map((p) => [p.name, build(checker.getTypeOfSymbol(p), p.name, depth + 1)]),
    );
  }
  return build(checker.getTypeAtLocation(declared), typeName, 0);
}
