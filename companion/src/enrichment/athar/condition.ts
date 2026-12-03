// Athar / Sigma condition grammar (#3168): `and`, `or`, `not`, parentheses, `1 of <pattern>`,
// `all of <pattern>`, `1 of them`, `all of them`. Precedence: not > and > or. Evaluated with Kleene
// three-valued logic so a selection on a field the data source never supplies stays "unknown" —
// `selection and not filter` on an unknown filter is unknown, never a match.

import type { CondNode, Tri } from "./types.js";

type Token = { kind: "word"; text: string } | { kind: "lparen" } | { kind: "rparen" };

function tokenize(src: string): Token[] {
  const out: Token[] = [];
  const re = /\s*(\(|\)|[^\s()]+)/gy;
  let m: RegExpExecArray | null;
  let pos = 0;
  while ((m = re.exec(src)) !== null) {
    pos = re.lastIndex;
    if (m[1] === "(") out.push({ kind: "lparen" });
    else if (m[1] === ")") out.push({ kind: "rparen" });
    else out.push({ kind: "word", text: m[1] });
  }
  if (src.slice(pos).trim()) throw new Error(`condition: cannot read "${src.slice(pos)}"`);
  return out;
}

function globToRegExp(pattern: string): RegExp {
  const body = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${body}$`);
}

class Parser {
  private i = 0;
  constructor(
    private readonly toks: Token[],
    private readonly names: readonly string[],
  ) {}

  parse(): CondNode {
    const node = this.or();
    if (this.i < this.toks.length) throw new Error("condition: unexpected trailing input");
    return node;
  }

  private peekWord(): string | undefined {
    const t = this.toks[this.i];
    return t?.kind === "word" ? t.text.toLowerCase() : undefined;
  }

  private or(): CondNode {
    const kids = [this.and()];
    while (this.peekWord() === "or") {
      this.i++;
      kids.push(this.and());
    }
    return kids.length === 1 ? kids[0] : { op: "or", kids };
  }

  private and(): CondNode {
    const kids = [this.unary()];
    while (this.peekWord() === "and") {
      this.i++;
      kids.push(this.unary());
    }
    return kids.length === 1 ? kids[0] : { op: "and", kids };
  }

  private unary(): CondNode {
    if (this.peekWord() === "not") {
      this.i++;
      return { op: "not", kid: this.unary() };
    }
    return this.primary();
  }

  private primary(): CondNode {
    const t = this.toks[this.i++];
    if (!t) throw new Error("condition: unexpected end");
    if (t.kind === "lparen") {
      const inner = this.or();
      if (this.toks[this.i++]?.kind !== "rparen") throw new Error("condition: missing )");
      return inner;
    }
    if (t.kind === "rparen") throw new Error("condition: unexpected )");
    const word = t.text;
    if (/^(1|all)$/i.test(word) && this.peekWord() === "of") {
      this.i++;
      const target = this.toks[this.i++];
      if (target?.kind !== "word") throw new Error("condition: `of` needs a pattern");
      const pick =
        target.text.toLowerCase() === "them"
          ? [...this.names]
          : this.names.filter((n) => globToRegExp(target.text).test(n));
      if (!pick.length) throw new Error(`condition: "${target.text}" names no selection`);
      const kids: CondNode[] = pick.map((name) => ({ op: "sel", name }));
      if (kids.length === 1) return kids[0];
      return { op: word === "1" ? "or" : "and", kids };
    }
    if (["and", "or", "not", "of"].includes(word.toLowerCase()))
      throw new Error(`condition: unexpected "${word}"`);
    if (!this.names.includes(word)) throw new Error(`condition: unknown selection "${word}"`);
    return { op: "sel", name: word };
  }
}

/** Parse a condition over the rule's selection names. Throws on anything malformed. */
export function parseCondition(src: string, names: readonly string[]): CondNode {
  return new Parser(tokenize(src), names).parse();
}

export function triAnd(vals: Iterable<Tri>): Tri {
  let unknown = false;
  for (const v of vals) {
    if (v === false) return false;
    if (v === "unknown") unknown = true;
  }
  return unknown ? "unknown" : true;
}

export function triOr(vals: Iterable<Tri>): Tri {
  let unknown = false;
  for (const v of vals) {
    if (v === true) return true;
    if (v === "unknown") unknown = true;
  }
  return unknown ? "unknown" : false;
}

export function triNot(v: Tri): Tri {
  return v === "unknown" ? "unknown" : !v;
}

export function evalCondition(node: CondNode, sel: (name: string) => Tri): Tri {
  switch (node.op) {
    case "sel":
      return sel(node.name);
    case "not":
      return triNot(evalCondition(node.kid, sel));
    case "and":
      return triAnd(node.kids.map((k) => evalCondition(k, sel)));
    case "or":
      return triOr(node.kids.map((k) => evalCondition(k, sel)));
  }
}
